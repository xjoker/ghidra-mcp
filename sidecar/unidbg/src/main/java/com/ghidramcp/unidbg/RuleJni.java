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

    private boolean hasRule(String signature) {
        return signature != null && rules.containsKey(signature);
    }

    private Object resolveRuleRaw(String signature) {
        JsonElement el = rules.get(signature);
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
        if (raw instanceof byte[] bytes) {
            return new ByteArray(vm, bytes);
        }
        String retType = extractReturnDescriptor(signature);
        if ("[B".equals(retType)) {
            return new ByteArray(vm, String.valueOf(raw).getBytes(StandardCharsets.UTF_8));
        }
        if ("Ljava/lang/String;".equals(retType) || raw instanceof String) {
            return new StringObject(vm, String.valueOf(raw));
        }
        if (retType != null && retType.startsWith("L") && retType.endsWith(";")) {
            String className = retType.substring(1, retType.length() - 1);
            return vm.resolveClass(className).newObject(raw);
        }
        return new StringObject(vm, String.valueOf(raw));
    }

    private int toInt(Object raw) {
        if (raw == null) {
            return 0;
        }
        if (raw instanceof Number n) {
            return n.intValue();
        }
        if (raw instanceof Boolean b) {
            return b ? 1 : 0;
        }
        try {
            return Integer.decode(String.valueOf(raw).trim());
        } catch (NumberFormatException ignored) {
            return 0;
        }
    }

    private long toLong(Object raw) {
        if (raw == null) {
            return 0L;
        }
        if (raw instanceof Number n) {
            return n.longValue();
        }
        if (raw instanceof Boolean b) {
            return b ? 1L : 0L;
        }
        try {
            return Long.decode(String.valueOf(raw).trim());
        } catch (NumberFormatException ignored) {
            return 0L;
        }
    }

    private boolean toBoolean(Object raw) {
        if (raw == null) {
            return false;
        }
        if (raw instanceof Boolean b) {
            return b;
        }
        if (raw instanceof Number n) {
            return n.intValue() != 0;
        }
        return Boolean.parseBoolean(String.valueOf(raw).trim());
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
        byte[] out = new byte[len / 2];
        for (int i = 0; i + 1 < len; i += 2) {
            out[i / 2] = (byte) ((Character.digit(clean.charAt(i), 16) << 4)
                    + Character.digit(clean.charAt(i + 1), 16));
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
        try {
            return super.callObjectMethod(vm, dvmObject, signature, varArg);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
        try {
            return super.callObjectMethodV(vm, dvmObject, signature, vaList);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
        try {
            return super.callStaticObjectMethod(vm, dvmClass, signature, varArg);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
        try {
            return super.callStaticObjectMethodV(vm, dvmClass, signature, vaList);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toInt(resolveRuleRaw(signature));
        }
        try {
            return super.callIntMethod(vm, dvmObject, signature, varArg);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toInt(resolveRuleRaw(signature));
        }
        try {
            return super.callIntMethodV(vm, dvmObject, signature, vaList);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toInt(resolveRuleRaw(signature));
        }
        try {
            return super.callStaticIntMethod(vm, dvmClass, signature, varArg);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toInt(resolveRuleRaw(signature));
        }
        try {
            return super.callStaticIntMethodV(vm, dvmClass, signature, vaList);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toLong(resolveRuleRaw(signature));
        }
        try {
            return super.callLongMethod(vm, dvmObject, signature, varArg);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toLong(resolveRuleRaw(signature));
        }
        try {
            return super.callLongMethodV(vm, dvmObject, signature, vaList);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toLong(resolveRuleRaw(signature));
        }
        try {
            return super.callStaticLongMethod(vm, dvmClass, signature, varArg);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toLong(resolveRuleRaw(signature));
        }
        try {
            return super.callStaticLongMethodV(vm, dvmClass, signature, vaList);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toBoolean(resolveRuleRaw(signature));
        }
        try {
            return super.callBooleanMethod(vm, dvmObject, signature, varArg);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toBoolean(resolveRuleRaw(signature));
        }
        try {
            return super.callBooleanMethodV(vm, dvmObject, signature, vaList);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toBoolean(resolveRuleRaw(signature));
        }
        try {
            return super.callStaticBooleanMethod(vm, dvmClass, signature, varArg);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toBoolean(resolveRuleRaw(signature));
        }
        try {
            return super.callStaticBooleanMethodV(vm, dvmClass, signature, vaList);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            missingJni.add(signature);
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
            missingJni.add(signature);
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
            missingJni.add(signature);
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
            missingJni.add(signature);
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
            missingJni.add(signature);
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
            missingJni.add(signature);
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
            return toInt(resolveRuleRaw(signature));
        }
        try {
            return super.getIntField(vm, dvmObject, signature);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toInt(resolveRuleRaw(signature));
        }
        try {
            return super.getStaticIntField(vm, dvmClass, signature);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toLong(resolveRuleRaw(signature));
        }
        try {
            return super.getLongField(vm, dvmObject, signature);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toLong(resolveRuleRaw(signature));
        }
        try {
            return super.getStaticLongField(vm, dvmClass, signature);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toBoolean(resolveRuleRaw(signature));
        }
        try {
            return super.getBooleanField(vm, dvmObject, signature);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toBoolean(resolveRuleRaw(signature));
        }
        try {
            return super.getStaticBooleanField(vm, dvmClass, signature);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
            if (autoStub) {
                recordAutoStub("getStaticBooleanField", signature, false);
                return false;
            }
            throw e;
        }
    }

    // --- Object instantiation ---

    @Override
    public DvmObject<?> newObject(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        if (hasRule(signature)) {
            ruleHits++;
            return toDvmObject(vm, signature, resolveRuleRaw(signature));
        }
        try {
            return super.newObject(vm, dvmClass, signature, varArg);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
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
            return toDvmObject(vm, signature, resolveRuleRaw(signature));
        }
        try {
            return super.newObjectV(vm, dvmClass, signature, vaList);
        } catch (UnsupportedOperationException e) {
            missingJni.add(signature);
            if (autoStub) {
                recordAutoStub("newObjectV", signature, "new " + dvmClass.getClassName() + "(null)");
                return dvmClass.newObject(null);
            }
            throw e;
        }
    }
}
