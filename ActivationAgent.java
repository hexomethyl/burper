package activation;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.IllegalClassFormatException;
import java.lang.instrument.Instrumentation;
import java.nio.charset.StandardCharsets;
import java.security.ProtectionDomain;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;
import java.util.prefs.BackingStoreException;
import java.util.prefs.Preferences;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import jdk.internal.org.objectweb.asm.ClassReader;
import jdk.internal.org.objectweb.asm.ClassWriter;
import jdk.internal.org.objectweb.asm.Opcodes;
import jdk.internal.org.objectweb.asm.tree.AbstractInsnNode;
import jdk.internal.org.objectweb.asm.tree.ClassNode;
import jdk.internal.org.objectweb.asm.tree.FieldInsnNode;
import jdk.internal.org.objectweb.asm.tree.InsnList;
import jdk.internal.org.objectweb.asm.tree.InsnNode;
import jdk.internal.org.objectweb.asm.tree.MethodNode;

public final class ActivationAgent {
    private static final String EDITION_OWNER = "burp/api/montoya/core/BurpSuiteEdition";
    private static final String EDITION_DESC = "()L" + EDITION_OWNER + ";";
    private static final byte[] EDITION_MARKER = "BurpSuiteEdition".getBytes(StandardCharsets.US_ASCII);
    private static final String FEATURE_GATE = "burp/Zdl5";
    private static final String FEATURE_GATE_DESC = "(Lburp/Zjgd;)Z";

    private ActivationAgent() {}

    public static void premain(String agentArgs, Instrumentation inst) throws Exception {
        configurePreferences();
        File jar = locateBurpJar();
        String brand = null;
        String proField = null;
        try (ZipFile zip = new ZipFile(jar)) {
            for (Enumeration<? extends ZipEntry> entries = zip.entries(); entries.hasMoreElements(); ) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) {
                    continue;
                }
                byte[] bytes = readEntry(zip, entry);
                if (indexOf(bytes, EDITION_MARKER) < 0) {
                    continue;
                }
                ClassNode cn = new ClassNode();
                new ClassReader(bytes).accept(cn, 0);
                for (MethodNode method : cn.methods) {
                    if (!EDITION_DESC.equals(method.desc)) {
                        continue;
                    }
                    InsnList insns = method.instructions;
                    for (int i = 0; i < insns.size() && brand == null; i++) {
                        AbstractInsnNode insn = insns.get(i);
                        if (!(insn instanceof FieldInsnNode)) {
                            continue;
                        }
                        FieldInsnNode field = (FieldInsnNode) insn;
                        if (field.getOpcode() != Opcodes.GETSTATIC
                                || !EDITION_OWNER.equals(field.owner)
                                || !"PROFESSIONAL".equals(field.name)) {
                            continue;
                        }
                        for (int j = i - 1; j >= 0; j--) {
                            AbstractInsnNode prev = insns.get(j);
                            if (!(prev instanceof FieldInsnNode)) {
                                continue;
                            }
                            FieldInsnNode candidate = (FieldInsnNode) prev;
                            if (candidate.getOpcode() == Opcodes.GETSTATIC
                                    && !EDITION_OWNER.equals(candidate.owner)
                                    && candidate.desc.startsWith("L")
                                    && candidate.desc.endsWith(";")) {
                                brand = candidate.owner;
                                proField = candidate.name;
                                break;
                            }
                        }
                    }
                }
            }
            if (brand == null) {
                throw new IllegalStateException("[activation] cannot locate edition class");
            }
            String desc = "()L" + brand + ";";
            byte[] brandBytes = brand.getBytes(StandardCharsets.US_ASCII);
            Set<String> targets = new HashSet<>();
            for (Enumeration<? extends ZipEntry> entries = zip.entries(); entries.hasMoreElements(); ) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) {
                    continue;
                }
                byte[] bytes = readEntry(zip, entry);
                if (indexOf(bytes, brandBytes) < 0) {
                    continue;
                }
                ClassNode cn = new ClassNode();
                new ClassReader(bytes).accept(cn, 0);
                for (MethodNode method : cn.methods) {
                    if (desc.equals(method.desc)
                            && (method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) == 0) {
                        targets.add(cn.name);
                        break;
                    }
                }
            }
            System.err.println("[activation] edition " + brand + " professional=" + proField
                    + " targets=" + targets.size());
            inst.addTransformer(new Transformer(desc, brand, proField, targets), false);
        }
    }

    private static void configurePreferences() throws BackingStoreException {
        Preferences prefs = Preferences.userRoot().node("burp");
        prefs.put("burp.eula", "2147483647");
        prefs.putBoolean("use_community_edition", true);
        for (String key : prefs.keys()) {
            if (key.matches("(?:expired_)?license\\d+")) {
                prefs.remove(key);
            }
        }
        prefs.flush();
    }

    private static File locateBurpJar() throws Exception {
        String classPath = System.getProperty("java.class.path");
        if (classPath != null && !classPath.isEmpty()) {
            File first = new File(classPath.split(File.pathSeparator, 2)[0]);
            if (first.isFile()) {
                return first;
            }
        }
        Class<?> start = Class.forName("burp.StartBurp", false, ClassLoader.getSystemClassLoader());
        return new File(start.getProtectionDomain().getCodeSource().getLocation().toURI());
    }

    private static byte[] readEntry(ZipFile zip, ZipEntry entry) throws IOException {
        try (InputStream in = zip.getInputStream(entry)) {
            return in.readAllBytes();
        }
    }

    private static int indexOf(byte[] data, byte[] pattern) {
        outer:
        for (int i = 0; i <= data.length - pattern.length; i++) {
            for (int j = 0; j < pattern.length; j++) {
                if (data[i + j] != pattern[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    private static final class Transformer implements ClassFileTransformer {
        private final String desc;
        private final String brand;
        private final String proField;
        private final Set<String> targets;

        Transformer(String desc, String brand, String proField, Set<String> targets) {
            this.desc = desc;
            this.brand = brand;
            this.proField = proField;
            this.targets = targets;
        }

        @Override
        public byte[] transform(ClassLoader classLoader, String className, Class<?> classBeingRedefined,
                ProtectionDomain protectionDomain, byte[] classfileBuffer) throws IllegalClassFormatException {
            if (className == null) {
                return null;
            }
            boolean featureGate = FEATURE_GATE.equals(className);
            if (!featureGate && !targets.contains(className)) {
                return null;
            }
            try {
                ClassNode cn = new ClassNode();
                new ClassReader(classfileBuffer).accept(cn, 0);
                boolean changed = false;
                for (MethodNode method : cn.methods) {
                    if (featureGate) {
                        if (!FEATURE_GATE_DESC.equals(method.desc)
                                || (method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
                            continue;
                        }
                        clearMethod(method);
                        method.instructions.add(new InsnNode(Opcodes.ICONST_1));
                        method.instructions.add(new InsnNode(Opcodes.IRETURN));
                        changed = true;
                        continue;
                    }
                    if (!desc.equals(method.desc)
                            || (method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
                        continue;
                    }
                    clearMethod(method);
                    method.instructions.add(
                            new FieldInsnNode(Opcodes.GETSTATIC, brand, proField, "L" + brand + ";"));
                    method.instructions.add(new InsnNode(Opcodes.ARETURN));
                    changed = true;
                }
                if (!changed) {
                    return null;
                }
                ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
                cn.accept(writer);
                return writer.toByteArray();
            } catch (Throwable e) {
                throw new RuntimeException("[activation] transform failed for " + className, e);
            }
        }
    }

    private static void clearMethod(MethodNode method) {
        method.instructions.clear();
        method.tryCatchBlocks.clear();
        method.localVariables = null;
        method.visibleLocalVariableAnnotations = null;
        method.invisibleLocalVariableAnnotations = null;
    }
}
