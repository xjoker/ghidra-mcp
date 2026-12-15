package com.ghidramcp.unidbg;

import com.github.unidbg.linux.android.dvm.AbstractJni;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VaList;
import com.github.unidbg.linux.android.dvm.VarArg;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.linux.android.dvm.array.IntArray;
import com.github.unidbg.linux.android.dvm.jni.ProxyDvmObject;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/**
 * Declarative, rule-driven JNI bridge for zero-code unidbg emulation.
 *
 * <p>Resolution order for each JNI callback:
 * <ol>
 *   <li>Explicit declarative rule in {@code rules} (supports {@code const}, {@code profile_var},
 *       {@code apk_field}, {@code byte_array}, {@code null}).</li>
 *   <li>Built-in {@link AbstractJni} defaults.</li>
 *   <li>When {@code autoStub=true}, tolerant typed fallback value with full telemetry recording.</li>
 * </ol>
 */
public class RuleJni extends AbstractJni {

    private static final int MAX_AUTO_STUB_LOG = 256;

    private final Map<String, JsonElement> rules;
    private final Map<String, String> profileVars;
    private final Map<String, String> apkFields;
    private final boolean autoStub;

    private final Set<String> missingJni = new LinkedHashSet<>();
    private final List<Map<String, Object>> autoStubbedCalls = new ArrayList<>();
    private int ruleHits = 0;
    private volatile Map<String, JsonElement> roundRuleOverrides = Collections.emptyMap();
    private volatile Consumer<String> missingJniListener;

    public RuleJni(
            Map<String, JsonElement> rules,
            Map<String, String> profileVars,
            Map<String, String> apkFields,
            boolean autoStub
    ) {
        this.rules = rules != null ? rules : Collections.emptyMap();
        this.profileVars = profileVars != null ? profileVars : Collections.emptyMap();
        this.apkFields = apkFields != null ? apkFields : Collections.emptyMap();
        this.autoStub = autoStub;
    }

    public List<String> getMissingJni() {
        return new ArrayList<>(missingJni);
    }

    public List<Map<String, Object>> getAutoStubbedCalls() {
        return Collections.unmodifiableList(autoStubbedCalls);
    }

    public int getRuleHits() {
        return ruleHits;
    }

    public void setRoundRuleOverrides(Map<String, JsonElement> overrides) {
        this.roundRuleOverrides = (overrides != null && !overrides.isEmpty()) ? overrides : Collections.emptyMap();
    }

    public void clearRoundRuleOverrides() {
        this.roundRuleOverrides = Collections.emptyMap();
    }

    public void setMissingJniListener(Consumer<String> listener) {
        this.missingJniListener = listener;
    }

    private void recordMissingJni(String signature) {
        missingJni.add(signature);
        Consumer<String> listener = this.missingJniListener;
        if (listener != null) {
            listener.accept(signature);
        }
    }

    private boolean hasRule(String signature) {
        if (signature == null) {
            return false;
        }
        Map<String, JsonElement> ov = this.roundRuleOverrides;
        return (ov != null && ov.containsKey(signature)) || rules.containsKey(signature);
    }

    private Object resolveRuleRaw(String signature) {
        Map<String, JsonElement> ov = this.roundRuleOverrides;
        JsonElement el = (ov != null && ov.containsKey(signature)) ? ov.get(signature) : rules.get(signature);
        if (el == null || el.isJsonNull()) {
            return null;
        }
        if (el.isJsonPrimitive()) {
            JsonPrimitive p = el.getAsJsonPrimitive();
            if (p.isBoolean()) {
                return p.getAsBoolean();
            }
            if (p.isNumber()) {
                return p.getAsNumber();
            }
            return p.getAsString();
        }
        if (el.isJsonObject()) {
            JsonObject obj = el.getAsJsonObject();
            String kind = obj.has("kind") && !obj.get("kind").isJsonNull()
                    ? obj.get("kind").getAsString()
                    : null;

            if ("null".equals(kind)) {
                return null;
            }
            if ("profile_var".equals(kind) || obj.has("profile_var")) {
                String key = obj.has("key") ? obj.get("key").getAsString()
                        : obj.get("profile_var").getAsString();
                return profileVars.getOrDefault(key, "");
            }
            if ("apk_field".equals(kind) || obj.has("apk_field")) {
                String field = obj.has("field") ? obj.get("field").getAsString()
                        : obj.get("apk_field").getAsString();
                return apkFields.getOrDefault(field, "");
            }
            if ("byte_array".equals(kind) || obj.has("hex") || obj.has("base64")) {
                if (obj.has("hex") && !obj.get("hex").isJsonNull()) {
                    return hexToBytes(obj.get("hex").getAsString());
                }
                if (obj.has("base64") && !obj.get("base64").isJsonNull()) {
                    return Base64.getDecoder().decode(obj.get("base64").getAsString());
                }
                if (obj.has("value") && !obj.get("value").isJsonNull()) {
                    return obj.get("value").getAsString().getBytes(StandardCharsets.UTF_8);
                }
                return new byte[0];
            }
            if ("const".equals(kind) || obj.has("const") || obj.has("value")) {
                JsonElement val = obj.has("value") ? obj.get("value") : obj.get("const");
                if (val == null || val.isJsonNull()) {
                    return null;
                }
                if (val.isJsonPrimitive()) {
                    JsonPrimitive p = val.getAsJsonPrimitive();
                    if (p.isBoolean()) {
                        return p.getAsBoolean();
                    }
                    if (p.isNumber()) {
                        return p.getAsNumber();
                    }
                    return p.getAsString();
                }
                return val.toString();
            }
        }
        return el.toString();
    }

    private DvmObject<?> toDvmObject(BaseVM vm, String signature, Object raw) {
        if (raw == null) {
            return null;
        }
        if (raw instanceof DvmObject<?> dvmObj) {
            return dvmObj;
        }
        String retType = extractReturnDescriptor(signature);
        if ("[B".equals(retType)) {
            if (raw instanceof byte[] bytes) {
                return new ByteArray(vm, bytes);
            }
            return new ByteArray(vm, String.valueOf(raw).getBytes(StandardCharsets.UTF_8));
        }
        if ("[I".equals(retType)) {
            return new IntArray(vm, toIntArray(raw, signature));
        }
        if ("Ljava/lang/String;".equals(retType)) {
            return new StringObject(vm, String.valueOf(raw));
        }
        if (retType != null && retType.startsWith("L") && retType.endsWith(";")) {
            String className = retType.substring(1, retType.length() - 1);
            return vm.resolveClass(className).newObject(raw);
        }
        if (raw instanceof byte[] bytes) {
            return new ByteArray(vm, bytes);
        }
        if (retType == null && raw instanceof String s) {
            return new StringObject(vm, s);
        }
        return vm.resolveClass("java/lang/Object").newObject(raw);
    }

    private DvmObject<?> constructRuleObject(BaseVM vm, DvmClass dvmClass, String signature, Object raw) {
        if (raw == null) {
            return null;
        }
        if (raw instanceof DvmObject<?> dvmObj) {
            return dvmObj;
        }
        if (dvmClass == null) {
            return vm.resolveClass("java/lang/Object").newObject(raw);
        }
        if ("java/lang/String".equals(dvmClass.getClassName())) {
            return new StringObject(vm, String.valueOf(raw));
        }
        return dvmClass.newObject(raw);
    }

    private int[] toIntArray(Object raw, String signature) {
        if (raw instanceof int[] ints) {
            return ints;
        }
        if (raw instanceof List<?> list) {
            int[] out = new int[list.size()];
            for (int i = 0; i < list.size(); i++) {
                out[i] = toInt(list.get(i), signature);
            }
            return out;
        }
        String text = String.valueOf(raw).trim();
        if (text.isEmpty() || "[]".equals(text)) {
            return new int[0];
        }
        if (text.startsWith("[") && text.endsWith("]")) {
            text = text.substring(1, text.length() - 1).trim();
        }
        if (text.isEmpty()) {
            return new int[0];
        }
        String[] parts = text.split(",");
        int[] out = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            out[i] = toInt(parts[i].trim(), signature);
        }
        return out;
    }

    private int toInt(Object raw, String signature) {
        if (raw == null) {
            return 0;
        }
        if (raw instanceof Number n) {
            return n.intValue();
        }
        if (raw instanceof Boolean b) {
            return b ? 1 : 0;
        }
        String s = String.valueOf(raw).trim();
        try {
            return Integer.decode(s);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid int JNI rule value for " + signature + ": " + raw, e);
        }
    }

    private long toLong(Object raw, String signature) {
        if (raw == null) {
            return 0L;
        }
        if (raw instanceof Number n) {
            return n.longValue();
        }
        if (raw instanceof Boolean b) {
            return b ? 1L : 0L;
        }
        String s = String.valueOf(raw).trim();
        try {
            return Long.decode(s);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid long JNI rule value for " + signature + ": " + raw, e);
        }
    }

    private float toFloat(Object raw, String signature) {
        if (raw == null) {
            return 0.0f;
        }
        if (raw instanceof Number n) {
            return n.floatValue();
        }
        String s = String.valueOf(raw).trim();
        try {
            return Float.parseFloat(s);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid float JNI rule value for " + signature + ": " + raw, e);
        }
    }

    private double toDouble(Object raw, String signature) {
        if (raw == null) {
            return 0.0d;
        }
        if (raw instanceof Number n) {
            return n.doubleValue();
        }
        String s = String.valueOf(raw).trim();
        try {
            return Double.parseDouble(s);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid double JNI rule value for " + signature + ": " + raw, e);
        }
    }

    private byte toByte(Object raw, String signature) {
        return (byte) toInt(raw, signature);
    }

    private short toShort(Object raw, String signature) {
        return (short) toInt(raw, signature);
    }

    private char toChar(Object raw, String signature) {
        if (raw == null) {
            return 0;
        }
        if (raw instanceof Character c) {
            return c;
        }
        if (raw instanceof Number n) {
            return (char) n.intValue();
        }
        String s = String.valueOf(raw);
        if (s.length() == 1) {
            return s.charAt(0);
        }
        return (char) toInt(raw, signature);
    }

    private static Number tryUnboxNumber(DvmObject<?> dvmObject, String signature, String methodSuffix) {
        if (dvmObject == null || signature == null || !signature.endsWith(methodSuffix)) {
            return null;
        }
        Object val = dvmObject.getValue();
        return (val instanceof Number n) ? n : null;
    }

    private static Boolean tryUnboxBoolean(DvmObject<?> dvmObject, String signature) {
        if (dvmObject == null || signature == null || !signature.endsWith("->booleanValue()Z")) {
            return null;
        }
        Object val = dvmObject.getValue();
        return (val instanceof Boolean b) ? b : null;
    }

    private static Character tryUnboxChar(DvmObject<?> dvmObject, String signature) {
        if (dvmObject == null || signature == null || !signature.endsWith("->charValue()C")) {
            return null;
        }
        Object val = dvmObject.getValue();
        return (val instanceof Character c) ? c : null;
    }

    private static DvmObject<?> tryWrapperObjectMethod(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        if (dvmObject == null || signature == null) {
            return null;
        }
        Object val = dvmObject.getValue();
        if (signature.endsWith("->toString()Ljava/lang/String;")
                && (val instanceof Number || val instanceof Boolean || val instanceof Character)) {
            return new StringObject(vm, String.valueOf(val));
        }
        return null;
    }

    private static DvmObject<?> tryBoxStaticValueOf(BaseVM vm, String signature, VarArg args) {
        if (vm == null || signature == null || args == null) {
            return null;
        }
        return switch (signature) {
            case "java/lang/Integer->valueOf(I)Ljava/lang/Integer;" -> ProxyDvmObject.createObject(vm, args.getIntArg(0));
            case "java/lang/Long->valueOf(J)Ljava/lang/Long;" -> ProxyDvmObject.createObject(vm, args.getLongArg(0));
            case "java/lang/Boolean->valueOf(Z)Ljava/lang/Boolean;" -> ProxyDvmObject.createObject(vm, args.getIntArg(0) != 0);
            case "java/lang/Double->valueOf(D)Ljava/lang/Double;" -> ProxyDvmObject.createObject(vm, args.getDoubleArg(0));
            case "java/lang/Float->valueOf(F)Ljava/lang/Float;" -> ProxyDvmObject.createObject(vm, args.getFloatArg(0));
            case "java/lang/Short->valueOf(S)Ljava/lang/Short;" -> ProxyDvmObject.createObject(vm, (short) args.getIntArg(0));
            case "java/lang/Byte->valueOf(B)Ljava/lang/Byte;" -> ProxyDvmObject.createObject(vm, (byte) args.getIntArg(0));
            case "java/lang/Character->valueOf(C)Ljava/lang/Character;" -> ProxyDvmObject.createObject(vm, (char) args.getIntArg(0));
            default -> null;
        };
    }

    private boolean toBoolean(Object raw, String signature) {
        if (raw == null) {
            return false;
        }
        if (raw instanceof Boolean b) {
            return b;
        }
        if (raw instanceof Number n) {
            return n.intValue() != 0;
        }
        String s = String.valueOf(raw).trim().toLowerCase();
        if ("true".equals(s) || "1".equals(s)) {
            return true;
        }
        if ("false".equals(s) || "0".equals(s)) {
            return false;
        }
        throw new IllegalArgumentException("Invalid boolean JNI rule value for " + signature + ": " + raw);
    }

    private DvmObject<?> autoStubObject(BaseVM vm, String callbackName, String signature) {
        String retType = extractReturnDescriptor(signature);
        DvmObject<?> stub;
        String desc;
        if ("Ljava/lang/String;".equals(retType)) {
            stub = new StringObject(vm, "");
            desc = "\"\"";
        } else if ("[B".equals(retType)) {
            stub = new ByteArray(vm, new byte[0]);
            desc = "byte[0]";
        } else if ("[I".equals(retType)) {
            stub = new IntArray(vm, new int[0]);
            desc = "int[0]";
        } else if (retType != null && retType.startsWith("L") && retType.endsWith(";")) {
            String clsName = retType.substring(1, retType.length() - 1);
            stub = vm.resolveClass(clsName).newObject(null);
            desc = "new " + clsName + "(null)";
        } else {
            stub = null;
            desc = "null";
        }
        recordAutoStub(callbackName, signature, desc);
        return stub;
    }

    private void recordAutoStub(String callbackName, String signature, Object fallbackValue) {
        if (autoStubbedCalls.size() >= MAX_AUTO_STUB_LOG) {
            return;
        }
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("callback", callbackName);
        entry.put("signature", signature);
        entry.put("fallback", fallbackValue);
        autoStubbedCalls.add(entry);
    }

    private static String extractReturnDescriptor(String signature) {
        if (signature == null) {
            return null;
        }
        int paren = signature.lastIndexOf(')');
        if (paren >= 0 && paren + 1 < signature.length()) {
            return signature.substring(paren + 1);
        }
        // Field signature format: class/Name->fieldName:Descriptor
        int colon = signature.lastIndexOf(':');
        if (colon >= 0 && colon + 1 < signature.length()) {
            return signature.substring(colon + 1);
        }
        return null;
    }

    private static byte[] hexToBytes(String hex) {
        String clean = hex.replaceAll("\\s+", "");
        if (clean.startsWith("0x") || clean.startsWith("0X")) {
            clean = clean.substring(2);
        }
        int len = clean.length();
        if ((len & 1) != 0) {
            throw new IllegalArgumentException("Invalid hex string length: " + len);
        }
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            int hi = Character.digit(clean.charAt(i), 16);
            int lo = Character.digit(clean.charAt(i + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex character in JNI rule value");
            }
            out[i / 2] = (byte) ((hi << 4) + lo);
        }
        return out;
    }

    // --- Object methods ---

    @Override
    public DvmObject<?> callObjectMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return toDvmObject(vm, signature, resolveRuleRaw(signature));
        }
        DvmObject<?> wrapped = tryWrapperObjectMethod(vm, dvmObject, signature);
        if (wrapped != null) {
            return wrapped;
        }
        if (dvmObject == null) {
            recordMissingJni(signature);
            if (autoStub) {
                return autoStubObject(vm, "callObjectMethod", signature);
            }
            throw new UnsupportedOperationException("Null JNI target object for " + signature);
        }
        try {
            return super.callObjectMethod(vm, dvmObject, signature, varArg);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                return autoStubObject(vm, "callObjectMethod", signature);
            }
            throw e;
        }
    }

    @Override
    public DvmObject<?> callObjectMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return toDvmObject(vm, signature, resolveRuleRaw(signature));
        }
        DvmObject<?> wrapped = tryWrapperObjectMethod(vm, dvmObject, signature);
        if (wrapped != null) {
            return wrapped;
        }
        if (dvmObject == null) {
            recordMissingJni(signature);
            if (autoStub) {
                return autoStubObject(vm, "callObjectMethodV", signature);
            }
            throw new UnsupportedOperationException("Null JNI target object for " + signature);
        }
        try {
            return super.callObjectMethodV(vm, dvmObject, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                return autoStubObject(vm, "callObjectMethodV", signature);
            }
            throw e;
        }
    }

    @Override
    public DvmObject<?> callStaticObjectMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return toDvmObject(vm, signature, resolveRuleRaw(signature));
        }
        DvmObject<?> boxed = tryBoxStaticValueOf(vm, signature, varArg);
        if (boxed != null) {
            return boxed;
        }
        if (dvmClass == null) {
            recordMissingJni(signature);
            if (autoStub) {
                return autoStubObject(vm, "callStaticObjectMethod", signature);
            }
            throw new UnsupportedOperationException("Null JNI target class for " + signature);
        }
        try {
            return super.callStaticObjectMethod(vm, dvmClass, signature, varArg);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                return autoStubObject(vm, "callStaticObjectMethod", signature);
            }
            throw e;
        }
    }

    @Override
    public DvmObject<?> callStaticObjectMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return toDvmObject(vm, signature, resolveRuleRaw(signature));
        }
        DvmObject<?> boxed = tryBoxStaticValueOf(vm, signature, vaList);
        if (boxed != null) {
            return boxed;
        }
        if (dvmClass == null) {
            recordMissingJni(signature);
            if (autoStub) {
                return autoStubObject(vm, "callStaticObjectMethodV", signature);
            }
            throw new UnsupportedOperationException("Null JNI target class for " + signature);
        }
        try {
            return super.callStaticObjectMethodV(vm, dvmClass, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                return autoStubObject(vm, "callStaticObjectMethodV", signature);
            }
            throw e;
        }
    }

    // --- Int methods ---

    @Override
    public int callIntMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return toInt(resolveRuleRaw(signature), signature);
        }
        Number unboxed = tryUnboxNumber(dvmObject, signature, "->intValue()I");
        if (unboxed != null) {
            return unboxed.intValue();
        }
        if (dvmObject == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callIntMethod", signature, 0);
                return 0;
            }
            throw new UnsupportedOperationException("Null JNI target object for " + signature);
        }
        try {
            return super.callIntMethod(vm, dvmObject, signature, varArg);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callIntMethod", signature, 0);
                return 0;
            }
            throw e;
        }
    }

    @Override
    public int callIntMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return toInt(resolveRuleRaw(signature), signature);
        }
        Number unboxed = tryUnboxNumber(dvmObject, signature, "->intValue()I");
        if (unboxed != null) {
            return unboxed.intValue();
        }
        if (dvmObject == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callIntMethodV", signature, 0);
                return 0;
            }
            throw new UnsupportedOperationException("Null JNI target object for " + signature);
        }
        try {
            return super.callIntMethodV(vm, dvmObject, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callIntMethodV", signature, 0);
                return 0;
            }
            throw e;
        }
    }

    @Override
    public int callStaticIntMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return toInt(resolveRuleRaw(signature), signature);
        }
        if (dvmClass == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticIntMethod", signature, 0);
                return 0;
            }
            throw new UnsupportedOperationException("Null JNI target class for " + signature);
        }
        try {
            return super.callStaticIntMethod(vm, dvmClass, signature, varArg);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticIntMethod", signature, 0);
                return 0;
            }
            throw e;
        }
    }

    @Override
    public int callStaticIntMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return toInt(resolveRuleRaw(signature), signature);
        }
        if (dvmClass == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticIntMethodV", signature, 0);
                return 0;
            }
            throw new UnsupportedOperationException("Null JNI target class for " + signature);
        }
        try {
            return super.callStaticIntMethodV(vm, dvmClass, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticIntMethodV", signature, 0);
                return 0;
            }
            throw e;
        }
    }

    // --- Long methods ---

    @Override
    public long callLongMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return toLong(resolveRuleRaw(signature), signature);
        }
        Number unboxed = tryUnboxNumber(dvmObject, signature, "->longValue()J");
        if (unboxed != null) {
            return unboxed.longValue();
        }
        if (dvmObject == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callLongMethod", signature, 0L);
                return 0L;
            }
            throw new UnsupportedOperationException("Null JNI target object for " + signature);
        }
        try {
            return super.callLongMethod(vm, dvmObject, signature, varArg);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callLongMethod", signature, 0L);
                return 0L;
            }
            throw e;
        }
    }

    @Override
    public long callLongMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return toLong(resolveRuleRaw(signature), signature);
        }
        Number unboxed = tryUnboxNumber(dvmObject, signature, "->longValue()J");
        if (unboxed != null) {
            return unboxed.longValue();
        }
        if (dvmObject == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callLongMethodV", signature, 0L);
                return 0L;
            }
            throw new UnsupportedOperationException("Null JNI target object for " + signature);
        }
        try {
            return super.callLongMethodV(vm, dvmObject, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callLongMethodV", signature, 0L);
                return 0L;
            }
            throw e;
        }
    }

    @Override
    public long callStaticLongMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return toLong(resolveRuleRaw(signature), signature);
        }
        if (dvmClass == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticLongMethod", signature, 0L);
                return 0L;
            }
            throw new UnsupportedOperationException("Null JNI target class for " + signature);
        }
        try {
            return super.callStaticLongMethod(vm, dvmClass, signature, varArg);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticLongMethod", signature, 0L);
                return 0L;
            }
            throw e;
        }
    }

    @Override
    public long callStaticLongMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return toLong(resolveRuleRaw(signature), signature);
        }
        if (dvmClass == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticLongMethodV", signature, 0L);
                return 0L;
            }
            throw new UnsupportedOperationException("Null JNI target class for " + signature);
        }
        try {
            return super.callStaticLongMethodV(vm, dvmClass, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticLongMethodV", signature, 0L);
                return 0L;
            }
            throw e;
        }
    }

    // --- Boolean methods ---

    @Override
    public boolean callBooleanMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return toBoolean(resolveRuleRaw(signature), signature);
        }
        Boolean unboxed = tryUnboxBoolean(dvmObject, signature);
        if (unboxed != null) {
            return unboxed;
        }
        if (dvmObject == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callBooleanMethod", signature, false);
                return false;
            }
            throw new UnsupportedOperationException("Null JNI target object for " + signature);
        }
        try {
            return super.callBooleanMethod(vm, dvmObject, signature, varArg);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callBooleanMethod", signature, false);
                return false;
            }
            throw e;
        }
    }

    @Override
    public boolean callBooleanMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return toBoolean(resolveRuleRaw(signature), signature);
        }
        Boolean unboxed = tryUnboxBoolean(dvmObject, signature);
        if (unboxed != null) {
            return unboxed;
        }
        if (dvmObject == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callBooleanMethodV", signature, false);
                return false;
            }
            throw new UnsupportedOperationException("Null JNI target object for " + signature);
        }
        try {
            return super.callBooleanMethodV(vm, dvmObject, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callBooleanMethodV", signature, false);
                return false;
            }
            throw e;
        }
    }

    @Override
    public boolean callStaticBooleanMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return toBoolean(resolveRuleRaw(signature), signature);
        }
        if (dvmClass == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticBooleanMethod", signature, false);
                return false;
            }
            throw new UnsupportedOperationException("Null JNI target class for " + signature);
        }
        try {
            return super.callStaticBooleanMethod(vm, dvmClass, signature, varArg);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticBooleanMethod", signature, false);
                return false;
            }
            throw e;
        }
    }

    @Override
    public boolean callStaticBooleanMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return toBoolean(resolveRuleRaw(signature), signature);
        }
        if (dvmClass == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticBooleanMethodV", signature, false);
                return false;
            }
            throw new UnsupportedOperationException("Null JNI target class for " + signature);
        }
        try {
            return super.callStaticBooleanMethodV(vm, dvmClass, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticBooleanMethodV", signature, false);
                return false;
            }
            throw e;
        }
    }

    // --- Void methods ---

    @Override
    public void callVoidMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.callVoidMethod(vm, dvmObject, signature, varArg);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callVoidMethod", signature, "void");
                return;
            }
            throw e;
        }
    }

    @Override
    public void callVoidMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.callVoidMethodV(vm, dvmObject, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callVoidMethodV", signature, "void");
                return;
            }
            throw e;
        }
    }

    @Override
    public void callStaticVoidMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.callStaticVoidMethod(vm, dvmClass, signature, varArg);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticVoidMethod", signature, "void");
                return;
            }
            throw e;
        }
    }

    @Override
    public void callStaticVoidMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.callStaticVoidMethodV(vm, dvmClass, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticVoidMethodV", signature, "void");
                return;
            }
            throw e;
        }
    }

    // --- Fields ---

    @Override
    public DvmObject<?> getObjectField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        if (hasRule(signature)) {
            ruleHits++;
            return toDvmObject(vm, signature, resolveRuleRaw(signature));
        }
        try {
            return super.getObjectField(vm, dvmObject, signature);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                return autoStubObject(vm, "getObjectField", signature);
            }
            throw e;
        }
    }

    @Override
    public DvmObject<?> getStaticObjectField(BaseVM vm, DvmClass dvmClass, String signature) {
        if (hasRule(signature)) {
            ruleHits++;
            return toDvmObject(vm, signature, resolveRuleRaw(signature));
        }
        try {
            return super.getStaticObjectField(vm, dvmClass, signature);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                return autoStubObject(vm, "getStaticObjectField", signature);
            }
            throw e;
        }
    }

    @Override
    public int getIntField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        if (hasRule(signature)) {
            ruleHits++;
            return toInt(resolveRuleRaw(signature), signature);
        }
        try {
            return super.getIntField(vm, dvmObject, signature);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("getIntField", signature, 0);
                return 0;
            }
            throw e;
        }
    }

    @Override
    public int getStaticIntField(BaseVM vm, DvmClass dvmClass, String signature) {
        if (hasRule(signature)) {
            ruleHits++;
            return toInt(resolveRuleRaw(signature), signature);
        }
        try {
            return super.getStaticIntField(vm, dvmClass, signature);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("getStaticIntField", signature, 0);
                return 0;
            }
            throw e;
        }
    }

    @Override
    public long getLongField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        if (hasRule(signature)) {
            ruleHits++;
            return toLong(resolveRuleRaw(signature), signature);
        }
        try {
            return super.getLongField(vm, dvmObject, signature);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("getLongField", signature, 0L);
                return 0L;
            }
            throw e;
        }
    }

    @Override
    public long getStaticLongField(BaseVM vm, DvmClass dvmClass, String signature) {
        if (hasRule(signature)) {
            ruleHits++;
            return toLong(resolveRuleRaw(signature), signature);
        }
        try {
            return super.getStaticLongField(vm, dvmClass, signature);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("getStaticLongField", signature, 0L);
                return 0L;
            }
            throw e;
        }
    }

    @Override
    public boolean getBooleanField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        if (hasRule(signature)) {
            ruleHits++;
            return toBoolean(resolveRuleRaw(signature), signature);
        }
        try {
            return super.getBooleanField(vm, dvmObject, signature);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("getBooleanField", signature, false);
                return false;
            }
            throw e;
        }
    }

    @Override
    public boolean getStaticBooleanField(BaseVM vm, DvmClass dvmClass, String signature) {
        if (hasRule(signature)) {
            ruleHits++;
            return toBoolean(resolveRuleRaw(signature), signature);
        }
        try {
            return super.getStaticBooleanField(vm, dvmClass, signature);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("getStaticBooleanField", signature, false);
                return false;
            }
            throw e;
        }
    }

    // --- Float / Double / Short / Byte / Char methods & fields ---

    @Override
    public float callFloatMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return toFloat(resolveRuleRaw(signature), signature);
        }
        Number unboxed = tryUnboxNumber(dvmObject, signature, "->floatValue()F");
        if (unboxed != null) {
            return unboxed.floatValue();
        }
        if (dvmObject == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callFloatMethodV", signature, 0.0f);
                return 0.0f;
            }
            throw new UnsupportedOperationException("Null JNI target object for " + signature);
        }
        try {
            return super.callFloatMethodV(vm, dvmObject, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callFloatMethodV", signature, 0.0f);
                return 0.0f;
            }
            throw e;
        }
    }

    @Override
    public float callStaticFloatMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return toFloat(resolveRuleRaw(signature), signature);
        }
        if (dvmClass == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticFloatMethod", signature, 0.0f);
                return 0.0f;
            }
            throw new UnsupportedOperationException("Null JNI target class for " + signature);
        }
        try {
            return super.callStaticFloatMethod(vm, dvmClass, signature, varArg);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticFloatMethod", signature, 0.0f);
                return 0.0f;
            }
            throw e;
        }
    }

    @Override
    public double callDoubleMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return toDouble(resolveRuleRaw(signature), signature);
        }
        Number unboxed = tryUnboxNumber(dvmObject, signature, "->doubleValue()D");
        if (unboxed != null) {
            return unboxed.doubleValue();
        }
        if (dvmObject == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callDoubleMethod", signature, 0.0d);
                return 0.0d;
            }
            throw new UnsupportedOperationException("Null JNI target object for " + signature);
        }
        try {
            return super.callDoubleMethod(vm, dvmObject, signature, varArg);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callDoubleMethod", signature, 0.0d);
                return 0.0d;
            }
            throw e;
        }
    }

    @Override
    public double callStaticDoubleMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return toDouble(resolveRuleRaw(signature), signature);
        }
        if (dvmClass == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticDoubleMethod", signature, 0.0d);
                return 0.0d;
            }
            throw new UnsupportedOperationException("Null JNI target class for " + signature);
        }
        try {
            return super.callStaticDoubleMethod(vm, dvmClass, signature, varArg);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callStaticDoubleMethod", signature, 0.0d);
                return 0.0d;
            }
            throw e;
        }
    }

    @Override
    public short callShortMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return toShort(resolveRuleRaw(signature), signature);
        }
        Number unboxed = tryUnboxNumber(dvmObject, signature, "->shortValue()S");
        if (unboxed != null) {
            return unboxed.shortValue();
        }
        if (dvmObject == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callShortMethodV", signature, (short) 0);
                return 0;
            }
            throw new UnsupportedOperationException("Null JNI target object for " + signature);
        }
        try {
            return super.callShortMethodV(vm, dvmObject, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callShortMethodV", signature, (short) 0);
                return 0;
            }
            throw e;
        }
    }

    @Override
    public byte callByteMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return toByte(resolveRuleRaw(signature), signature);
        }
        Number unboxed = tryUnboxNumber(dvmObject, signature, "->byteValue()B");
        if (unboxed != null) {
            return unboxed.byteValue();
        }
        if (dvmObject == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callByteMethodV", signature, (byte) 0);
                return 0;
            }
            throw new UnsupportedOperationException("Null JNI target object for " + signature);
        }
        try {
            return super.callByteMethodV(vm, dvmObject, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callByteMethodV", signature, (byte) 0);
                return 0;
            }
            throw e;
        }
    }

    @Override
    public char callCharMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return toChar(resolveRuleRaw(signature), signature);
        }
        Character unboxed = tryUnboxChar(dvmObject, signature);
        if (unboxed != null) {
            return unboxed;
        }
        if (dvmObject == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callCharMethodV", signature, (char) 0);
                return 0;
            }
            throw new UnsupportedOperationException("Null JNI target object for " + signature);
        }
        try {
            return super.callCharMethodV(vm, dvmObject, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("callCharMethodV", signature, (char) 0);
                return 0;
            }
            throw e;
        }
    }

    @Override
    public float getFloatField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        if (hasRule(signature)) {
            ruleHits++;
            return toFloat(resolveRuleRaw(signature), signature);
        }
        try {
            return super.getFloatField(vm, dvmObject, signature);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("getFloatField", signature, 0.0f);
                return 0.0f;
            }
            throw e;
        }
    }

    @Override
    public byte getByteField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        if (hasRule(signature)) {
            ruleHits++;
            return toByte(resolveRuleRaw(signature), signature);
        }
        try {
            return super.getByteField(vm, dvmObject, signature);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("getByteField", signature, (byte) 0);
                return 0;
            }
            throw e;
        }
    }

    @Override
    public byte getStaticByteField(BaseVM vm, DvmClass dvmClass, String signature) {
        if (hasRule(signature)) {
            ruleHits++;
            return toByte(resolveRuleRaw(signature), signature);
        }
        try {
            return super.getStaticByteField(vm, dvmClass, signature);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("getStaticByteField", signature, (byte) 0);
                return 0;
            }
            throw e;
        }
    }

    // --- Set field hooks ---

    @Override
    public void setObjectField(BaseVM vm, DvmObject<?> dvmObject, String signature, DvmObject<?> value) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.setObjectField(vm, dvmObject, signature, value);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("setObjectField", signature, "void");
                return;
            }
            throw e;
        }
    }

    @Override
    public void setIntField(BaseVM vm, DvmObject<?> dvmObject, String signature, int value) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.setIntField(vm, dvmObject, signature, value);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("setIntField", signature, "void");
                return;
            }
            throw e;
        }
    }

    @Override
    public void setLongField(BaseVM vm, DvmObject<?> dvmObject, String signature, long value) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.setLongField(vm, dvmObject, signature, value);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("setLongField", signature, "void");
                return;
            }
            throw e;
        }
    }

    @Override
    public void setBooleanField(BaseVM vm, DvmObject<?> dvmObject, String signature, boolean value) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.setBooleanField(vm, dvmObject, signature, value);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("setBooleanField", signature, "void");
                return;
            }
            throw e;
        }
    }

    @Override
    public void setFloatField(BaseVM vm, DvmObject<?> dvmObject, String signature, float value) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.setFloatField(vm, dvmObject, signature, value);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("setFloatField", signature, "void");
                return;
            }
            throw e;
        }
    }

    @Override
    public void setDoubleField(BaseVM vm, DvmObject<?> dvmObject, String signature, double value) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.setDoubleField(vm, dvmObject, signature, value);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("setDoubleField", signature, "void");
                return;
            }
            throw e;
        }
    }

    @Override
    public void setStaticObjectField(BaseVM vm, DvmClass dvmClass, String signature, DvmObject<?> value) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.setStaticObjectField(vm, dvmClass, signature, value);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("setStaticObjectField", signature, "void");
                return;
            }
            throw e;
        }
    }

    @Override
    public void setStaticIntField(BaseVM vm, DvmClass dvmClass, String signature, int value) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.setStaticIntField(vm, dvmClass, signature, value);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("setStaticIntField", signature, "void");
                return;
            }
            throw e;
        }
    }

    @Override
    public void setStaticLongField(BaseVM vm, DvmClass dvmClass, String signature, long value) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.setStaticLongField(vm, dvmClass, signature, value);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("setStaticLongField", signature, "void");
                return;
            }
            throw e;
        }
    }

    @Override
    public void setStaticBooleanField(BaseVM vm, DvmClass dvmClass, String signature, boolean value) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.setStaticBooleanField(vm, dvmClass, signature, value);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("setStaticBooleanField", signature, "void");
                return;
            }
            throw e;
        }
    }

    @Override
    public void setStaticFloatField(BaseVM vm, DvmClass dvmClass, String signature, float value) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.setStaticFloatField(vm, dvmClass, signature, value);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("setStaticFloatField", signature, "void");
                return;
            }
            throw e;
        }
    }

    @Override
    public void setStaticDoubleField(BaseVM vm, DvmClass dvmClass, String signature, double value) {
        if (hasRule(signature)) {
            ruleHits++;
            return;
        }
        try {
            super.setStaticDoubleField(vm, dvmClass, signature, value);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("setStaticDoubleField", signature, "void");
                return;
            }
            throw e;
        }
    }

    // --- Object instantiation ---

    @Override
    public DvmObject<?> newObject(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return constructRuleObject(vm, dvmClass, signature, resolveRuleRaw(signature));
        }
        if (dvmClass == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("newObject", signature, "null");
                return null;
            }
            throw new UnsupportedOperationException("Null JNI target class for " + signature);
        }
        try {
            return super.newObject(vm, dvmClass, signature, varArg);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("newObject", signature, "new " + dvmClass.getClassName() + "(null)");
                return dvmClass.newObject(null);
            }
            throw e;
        }
    }

    @Override
    public DvmObject<?> newObjectV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        if (hasRule(signature)) {
            ruleHits++;
            return constructRuleObject(vm, dvmClass, signature, resolveRuleRaw(signature));
        }
        if (dvmClass == null) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("newObjectV", signature, "null");
                return null;
            }
            throw new UnsupportedOperationException("Null JNI target class for " + signature);
        }
        try {
            return super.newObjectV(vm, dvmClass, signature, vaList);
        } catch (UnsupportedOperationException e) {
            recordMissingJni(signature);
            if (autoStub) {
                recordAutoStub("newObjectV", signature, "new " + dvmClass.getClassName() + "(null)");
                return dvmClass.newObject(null);
            }
            throw e;
        }
    }
}
