package activation;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.ClassTransform;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.MethodTransform;
import java.lang.classfile.Opcode;
import java.lang.classfile.instruction.FieldInstruction;
import java.lang.constant.ClassDesc;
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
            ClassFile classFile = ClassFile.of();
            edition:
            for (Enumeration<? extends ZipEntry> entries = zip.entries(); entries.hasMoreElements(); ) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) {
                    continue;
                }
                byte[] bytes = readEntry(zip, entry);
                if (indexOf(bytes, EDITION_MARKER) < 0) {
                    continue;
                }
                ClassModel model = classFile.parse(bytes);
                for (MethodModel method : model.methods()) {
                    if (!method.methodType().equalsString(EDITION_DESC)) {
                        continue;
                    }
                    CodeModel code = method.code().orElse(null);
                    if (code == null) {
                        continue;
                    }
                    String candidateOwner = null;
                    String candidateName = null;
                    for (CodeElement element : code) {
                        if (!(element instanceof FieldInstruction)) {
                            continue;
                        }
                        FieldInstruction field = (FieldInstruction) element;
                        if (field.opcode() != Opcode.GETSTATIC) {
                            continue;
                        }
                        String owner = field.owner().asInternalName();
                        String name = field.name().stringValue();
                        String type = field.type().stringValue();
                        if (EDITION_OWNER.equals(owner) && "PROFESSIONAL".equals(name)) {
                            if (candidateOwner != null) {
                                brand = candidateOwner;
                                proField = candidateName;
                                break edition;
                            }
                        } else if (!EDITION_OWNER.equals(owner)
                                && type.startsWith("L")
                                && type.endsWith(";")) {
                            candidateOwner = owner;
                            candidateName = name;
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
                ClassModel model = classFile.parse(bytes);
                for (MethodModel method : model.methods()) {
                    if (isReplaceable(method, desc)) {
                        targets.add(model.thisClass().asInternalName());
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
                ClassFile classFile = ClassFile.of();
                ClassModel model = classFile.parse(classfileBuffer);
                String targetDesc = featureGate ? FEATURE_GATE_DESC : desc;
                if (model.methods().stream().noneMatch(method -> isReplaceable(method, targetDesc))) {
                    return null;
                }
                ClassDesc brandClass = ClassDesc.ofDescriptor("L" + brand + ";");
                return classFile.transformClass(model, ClassTransform.transformingMethods(
                        method -> isReplaceable(method, targetDesc),
                        MethodTransform.dropping(element -> element instanceof CodeModel)
                                .andThen(MethodTransform.endHandler(methodBuilder -> methodBuilder.withCode(code -> {
                                    if (featureGate) {
                                        code.iconst_1();
                                        code.ireturn();
                                    } else {
                                        code.getstatic(brandClass, proField, brandClass);
                                        code.areturn();
                                    }
                                })))));
            } catch (Throwable e) {
                throw new RuntimeException("[activation] transform failed for " + className, e);
            }
        }
    }

    private static boolean isReplaceable(MethodModel method, String descriptor) {
        return method.methodType().equalsString(descriptor)
                && (method.flags().flagsMask() & (ClassFile.ACC_ABSTRACT | ClassFile.ACC_NATIVE)) == 0;
    }
}
