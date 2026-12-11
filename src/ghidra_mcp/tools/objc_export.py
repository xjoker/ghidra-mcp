"""把 Ghidra 的 Objective-C 元数据整理成 objc_header 的模型，供 program_export 写 class-dump 头文件。"""

from __future__ import annotations

from fnmatch import fnmatchcase
from functools import partial
from typing import Any

from .. import objc_chained
from ..objc_header import (
    CategoryModel,
    ClassModel,
    IvarModel,
    MethodModel,
    PropertyModel,
    ProtocolModel,
    render_header,
)
from ..runtime import ProgramWorkspace
from .binary import (
    _DYLD_COMPONENT_FORMAT,
    _build_chained_fixup_context,
    _entry_name,
    _extract_class_methods,
    _extract_method_tuples,
    _load_objc_metadata,
    _own_image_entries,
    _own_image_ranges,
    _protocol_names,
    _require_macho,
    _superclass_name,
)
from .navigation import ToolInputError

_MAX_ENTRIES = 50_000
_PREVIEW_LINES = 40
_PREVIEW_CHARS = 4000


def _method_models_from_tuples(methods: tuple[tuple[str, str, str], ...]) -> list[MethodModel]:
    return [MethodModel(name, types or "", impl) for name, impl, types in methods]


def _methods(method_list: Any) -> list[MethodModel]:
    return _method_models_from_tuples(_extract_method_tuples(method_list))


def _properties(property_list: Any) -> list[PropertyModel]:
    if property_list is None:
        return []
    return [
        PropertyModel(str(item.getName()), str(item.getAttributes() or ""))
        for item in property_list.getProperties()
    ]


def _ivars(ivar_list: Any, read_offset: Any) -> list[IvarModel]:
    if ivar_list is None:
        return []
    rows = []
    for item in ivar_list.getIvars():
        try:
            # getOffset 给的是存放偏移的变量（OBJC_IVAR_$_...）的地址，真正的偏移要从那里读。
            offset: int | None = read_offset(int(item.getOffset()))
        except Exception:  # noqa: BLE001 - 偏移槽读不到时只省略偏移
            offset = None
        rows.append(IvarModel(str(item.getName()), str(item.getType() or ""), offset))
    return rows


def _class_model(
    entry: Any,
    superclass_name: Any,
    read_offset: Any,
    chained_ctx: objc_chained.ChainedFixupContext | None = None,
) -> ClassModel:
    data = entry.getData()
    metaclass = entry.getISA()
    meta = None if metaclass is None else metaclass.getData()
    inst_methods, _inst_status = _extract_class_methods(data, chained_ctx)
    cls_methods, _cls_status = _extract_class_methods(meta, chained_ctx)
    return ClassModel(
        name="" if data is None else str(data.getName() or ""),
        superclass=superclass_name(entry.getSuperClass()),
        protocols=[] if data is None else _protocol_names(data.getBaseProtocols()),
        ivars=[] if data is None else _ivars(data.getInstanceVariables(), read_offset),
        properties=[] if data is None else _properties(data.getBaseProperties()),
        instance_methods=_method_models_from_tuples(inst_methods),
        class_methods=_method_models_from_tuples(cls_methods),
    )


def _protocol_model(entry: Any) -> ProtocolModel:
    return ProtocolModel(
        name=str(entry.getName()),
        protocols=_protocol_names(entry.getProtocols()),
        properties=_properties(entry.getInstanceProperties()),
        instance_methods=_methods(entry.getInstanceMethods()),
        class_methods=_methods(entry.getClassMethods()),
        optional_instance_methods=_methods(entry.getOptionalInstanceMethods()),
        optional_class_methods=_methods(entry.getOptionalClassMethods()),
    )


def _category_model(entry: Any) -> CategoryModel:
    target = entry.getCls()
    data = None if target is None else target.getData()
    return CategoryModel(
        name=str(entry.getName()),
        class_name=None if data is None else str(data.getName()),
        protocols=_protocol_names(entry.getProtocols()),
        properties=_properties(entry.getInstanceProperties()),
        instance_methods=_methods(entry.getInstanceMethods()),
        class_methods=_methods(entry.getClassMethods()),
    )


def selected(names: list[str | None], patterns: list[str] | None) -> bool:
    """patterns 为空时全选；否则任一非空名字匹配任一模式（fnmatch，区分大小写）。"""

    if not patterns:
        return True
    return any(fnmatchcase(name, pattern) for name in names if name for pattern in patterns)


def export_objc_header(
    workspace: ProgramWorkspace, program_id: str, patterns: list[str] | None
) -> tuple[str, dict[str, Any]]:
    """读取 Objective-C 元数据并渲染头文件；返回（文本，统计）。只读，不修改程序。"""

    if patterns is not None and (
        not patterns or len(patterns) > 1000 or any(not item.strip() for item in patterns)
    ):
        raise ToolInputError("classes 必须是 1 到 1000 个非空类名或 * ? 通配模式")
    api = workspace.get(program_id)
    program = api.getCurrentProgram()
    _require_macho(program, "program_export 的 objc_header")
    metadata = _load_objc_metadata(workspace, program)
    chained_ctx = _build_chained_fixup_context(workspace, program_id, api, program)
    try:
        ranges = (
            _own_image_ranges(program)
            if str(program.getExecutableFormat()) == _DYLD_COMPONENT_FORMAT
            else None
        )
        # 只含 dyld 缓存里被一并导入的 libobjc 等组件时，限定到本镜像的元数据。
        superclass_name = partial(_superclass_name, api)

        def read_offset(slot: int) -> int:
            return int(program.getMemory().getInt(api.toAddr(slot))) & 0xFFFFFFFF

        def _collect(kind: str, raw: Any, build: Any) -> list[Any]:
            return [
                build(item)
                for item in _own_image_entries(raw, ranges)
                if selected([_entry_name(kind, item)], patterns)
            ][:_MAX_ENTRIES]

        protocols = _collect("protocols", metadata.getProtocols(), _protocol_model)
        classes = _collect(
            "classes",
            metadata.getClasses(),
            lambda item: _class_model(item, superclass_name, read_offset, chained_ctx),
        )
        categories = [
            model
            for model in (_category_model(item) for item in _own_image_entries(metadata.getCategories(), ranges))
            if selected([model.class_name, model.name], patterns)
        ][:_MAX_ENTRIES]
    finally:
        metadata.close()
    classes.sort(key=lambda item: item.name)
    protocols.sort(key=lambda item: item.name)
    categories.sort(key=lambda item: (item.class_name or "", item.name))
    text = render_header(protocols, classes, categories, title=str(program.getName()))
    stats = {
        "classes": len(classes),
        "protocols": len(protocols),
        "categories": len(categories),
        "methods": sum(
            len(item.instance_methods) + len(item.class_methods) for item in (*classes, *categories)
        ),
        "properties": sum(len(item.properties) for item in classes),
        "ivars": sum(len(item.ivars) for item in classes),
    }
    return text, stats


def preview(text: str) -> str:
    """头文件开头的几十行，限制字符数，便于在对话里直接看。"""

    head = "\n".join(text.splitlines()[:_PREVIEW_LINES])
    return head if len(head) <= _PREVIEW_CHARS else head[:_PREVIEW_CHARS] + "\n…"
