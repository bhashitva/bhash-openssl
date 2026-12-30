import dev.bhash.backend.ManagedEmitter;
import dev.bhash.backend.NativeExports;
import dev.bhash.backend.llvm.LlvmEmitter;
import dev.bhash.frontend.SourceFile;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** Adapts the Bhash scalar LLVM backend to freestanding native objects. */
class EmitStatic {
    private static final String LINUX_X64 = "x86_64-unknown-linux-gnu";
    private static final String LINUX_ARM64 = "aarch64-unknown-linux-gnu";
    private static final String WINDOWS = "x86_64-pc-windows-msvc";
    private static final Pattern FUNCTION = Pattern.compile(
            "(?ms)^define internal (?:i64|i1|void) @bfn(\\d+)\\([^\\n]*\\n.*?^}");
    private static final Pattern REFERENCE = Pattern.compile("@bfn(\\d+)\\b");
    private static final Pattern GLOBAL = Pattern.compile("@([A-Za-z0-9_.]+)");

    // Target lowering for the signatures in memory.bhash. The clock primitive
    // uses Linux's two 64-bit timespec fields and CLOCK_REALTIME = 0.
    private static final Map<String, String> PRIMITIVES = Map.ofEntries(
        Map.entry("पीकेभाग", """
            i64 (i64 %a, i64 %b) {
              %q = udiv i64 %a, %b
              ret i64 %q
            }
            """),
        Map.entry("पीकेबाकी", """
            i64 (i64 %a, i64 %b) {
              %r = urem i64 %a, %b
              ret i64 %r
            }
            """),
        Map.entry("लिनक्सप्रणालीकॉल", """
            i64 (i64 %number, i64 %a, i64 %b, i64 %c, i64 %d, i64 %e, i64 %f) {
              %result = call i64 @bhash_linux_syscall(i64 %number, i64 %a, i64 %b, i64 %c, i64 %d, i64 %e, i64 %f)
              ret i64 %result
            }
            """),
        Map.entry("बाइटपढ़ो", """
            i64 (i64 %address) {
              %ptr = inttoptr i64 %address to ptr
              %byte = load i8, ptr %ptr, align 1
              %result = zext i8 %byte to i64
              ret i64 %result
            }
            """),
        Map.entry("बाइटलिखो", """
            void (i64 %address, i64 %value) {
              %ptr = inttoptr i64 %address to ptr
              %byte = trunc i64 %value to i8
              store i8 %byte, ptr %ptr, align 1
              ret void
            }
            """),
        Map.entry("शब्दपढ़ो", """
            i64 (i64 %address) {
              %ptr = inttoptr i64 %address to ptr
              %result = load i64, ptr %ptr, align 1
              ret i64 %result
            }
            """),
        Map.entry("शब्दलिखो", """
            void (i64 %address, i64 %value) {
              %ptr = inttoptr i64 %address to ptr
              store i64 %value, ptr %ptr, align 1
              ret void
            }
            """),
        Map.entry("बाइटमिटाओ", """
            void (i64 %address) {
              %ptr = inttoptr i64 %address to ptr
              store volatile i8 0, ptr %ptr, align 1
              ret void
            }
            """),
        Map.entry("यूनिक्समिलीसमय", clockMillis(0)),
        Map.entry("एकदिशमिलीसमय", clockMillis(1)),
        Map.entry("टीएलएसनिर्णय", """
            i64 (i64 %selector, i64 %context, i64 %address, i64 %size, i64 %destination) {
              %callback = inttoptr i64 %selector to ptr
              %source = inttoptr i64 %address to ptr
              %output = inttoptr i64 %destination to ptr
              %result = call i64 %callback(i64 %context, ptr %source, i64 %size, ptr %output)
              ret i64 %result
            }
            """),
        Map.entry("टिकटभंडारणलिखो", """
            i64 (i64 %writer, i64 %context, i64 %address, i64 %size) {
              %callback = inttoptr i64 %writer to ptr
              %source = inttoptr i64 %address to ptr
              %result = call i64 %callback(i64 %context, ptr %source, i64 %size)
              ret i64 %result
            }
            """)
    );

    private static String clockMillis(int clockId) {
        return """
            i64 () {
            entry:
              %ts = alloca [2 x i64], align 8
              %address = ptrtoint ptr %ts to i64
              %read = call i64 @bhash_linux_syscall(i64 228, i64 CLOCK_ID, i64 %address, i64 0, i64 0, i64 0, i64 0)
              %ok = icmp eq i64 %read, 0
              br i1 %ok, label %validate, label %invalid
            validate:
              %seconds = load i64, ptr %ts, align 8
              %subsecond = getelementptr i64, ptr %ts, i64 1
              %nanos = load i64, ptr %subsecond, align 8
              %sec_ok = icmp ule i64 %seconds, 253402300799
              %ns_ok = icmp ult i64 %nanos, 1000000000
              %bounded = and i1 %sec_ok, %ns_ok
              br i1 %bounded, label %convert, label %invalid
            convert:
              %whole = mul i64 %seconds, 1000
              %part = udiv i64 %nanos, 1000000
              %milliseconds = add i64 %whole, %part
              ret i64 %milliseconds
            invalid:
              ret i64 -1
            }
            """.replace("CLOCK_ID", Integer.toString(clockId));
    }

    public static void main(String[] args) throws Exception {
        var sources = new ArrayList<SourceFile>();
        for (String path : args[0].split(",")) {
            sources.add(new SourceFile(path, Files.readString(Path.of(path))));
        }
        boolean windows = args.length == 4 && args[3].equals("windows");
        String arch = System.getProperty("os.arch");
        boolean arm64 = !windows && (arch.equals("aarch64") || arch.equals("arm64"));
        String target = windows ? WINDOWS : arm64 ? LINUX_ARM64 : LINUX_X64;
        var primitives = new HashMap<>(PRIMITIVES);
        var declarations = new StringBuilder();
        if (arm64) {
            primitives.put("एपोलघटनाचौड़ाई", "i64 () { ret i64 16 }\n");
        }
        if (windows) {
            addWindowsImports(sources, primitives, declarations);
            primitives.put("विंडोजहै", "i1 () { ret i1 true }\n");
            declarations.append("@bhash_winsock_once = internal global i64 0, align 8\n");
            primitives.put("विंडोजसॉकेटस्थिति", """
                i64 () {
                  %address = ptrtoint ptr @bhash_winsock_once to i64
                  ret i64 %address
                }
                """);
            primitives.put("यूनिक्समिलीसमय", """
                i64 () {
                  %time = alloca i64, align 8
                  %address = ptrtoint ptr %time to i64
                  call void @GetSystemTimePreciseAsFileTime(i64 %address)
                  %ticks = load i64, ptr %time, align 8
                  %millis = udiv i64 %ticks, 10000
                  %unix = sub i64 %millis, 11644473600000
                  ret i64 %unix
                }
                """);
            primitives.put("एकदिशमिलीसमय", """
                i64 () {
                  %counts = alloca i64, align 8
                  %frequency = alloca i64, align 8
                  %a = ptrtoint ptr %counts to i64
                  %b = ptrtoint ptr %frequency to i64
                  %read = call i32 @QueryPerformanceCounter(i64 %a)
                  %rate = call i32 @QueryPerformanceFrequency(i64 %b)
                  %read_ok = icmp ne i32 %read, 0
                  %rate_ok = icmp ne i32 %rate, 0
                  %ok = and i1 %read_ok, %rate_ok
                  br i1 %ok, label %convert, label %invalid
                convert:
                  %ticks = load i64, ptr %counts, align 8
                  %hz = load i64, ptr %frequency, align 8
                  %sec = udiv i64 %ticks, %hz
                  %remainder = urem i64 %ticks, %hz
                  %whole = mul i64 %sec, 1000
                  %scaled = mul i64 %remainder, 1000
                  %part = udiv i64 %scaled, %hz
                  %millis = add i64 %whole, %part
                  ret i64 %millis
                invalid:
                  ret i64 -1
                }
                """);
        }
        var library = ManagedEmitter.libraryCore(sources, NativeExports.read(Path.of(args[1])));
        var ir = LlvmEmitter.emit(library.program(), "", false, "{}");
        // Bhash 0.34.0 emits the Linux x86-64 triple even on ARM64. Only the
        // target-independent scalar bodies are copied into the native module.
        if (!ir.contains("target triple = \"x86_64-") && !ir.contains("target triple = \"aarch64-")) {
            throw new IllegalStateException("Expected a 64-bit Linux or Windows LLVM module");
        }

        var functions = new HashMap<Integer, String>();
        var matches = FUNCTION.matcher(ir);
        while (matches.find()) functions.put(Integer.parseInt(matches.group(1)), matches.group());
        var names = new HashMap<Integer, String>();
        for (var function : library.program().functions()) names.put(function.id(), function.name());
        if (windows) {
            int adapter = functionId(names, "विंडोजप्रणालीकॉल");
            primitives.put("लिनक्सप्रणालीकॉल", """
                i64 (i64 %number, i64 %a, i64 %b, i64 %c, i64 %d, i64 %e, i64 %f) {
                  %result = call i64 @bfnADAPTER(i64 %number, i64 %a, i64 %b, i64 %c, i64 %d, i64 %e, i64 %f)
                  ret i64 %result
                }
                """.replace("ADAPTER", Integer.toString(adapter)));
        }
        // Keep platform trust-store imports reachable only from store users.
        if (names.containsValue("पीकेविश्वासक्रिया")) {
            int operation = functionId(names, "पीकेविश्वासक्रिया");
            primitives.put("विश्वासक्रियापता", """
                i64 () {
                  %address = ptrtoint ptr @bfnOPERATION to i64
                  ret i64 %address
                }
                """.replace("OPERATION", Integer.toString(operation)));
            primitives.put("विश्वासक्रियाचलाओ", """
                i64 (i64 %address, i64 %store, i64 %search, i64 %index) {
                  %operation = inttoptr i64 %address to ptr
                  %result = call i64 %operation(i64 %store, i64 %search, i64 %index)
                  ret i64 %result
                }
                """);
        }
        var symbols = new HashMap<Integer, String>();
        var queue = new ArrayDeque<Integer>();
        for (var export : library.exports()) {
            symbols.put(export.function().id(), export.symbol());
            queue.add(export.function().id());
        }

        var output = new StringBuilder("target triple = \"")
            .append(target).append("\"\n");
        if (windows) output.append(declarations);
        else output.append("declare hidden i64 @bhash_linux_syscall(i64, i64, i64, i64, i64, i64, i64)\n");
        // Embed the CLI inventory as read-only ASCII. Library-only builds
        // have no catalog dependency and the executable needs no sidecar.
        if (names.containsValue("पीकेसूचीपाठ")) {
            String catalog = String.join("\n", Files.readAllLines(Path.of("src/pki_list.txt"))) + "\n";
            if (!catalog.matches("[ -~\\n]+") || catalog.contains("\"") || catalog.contains("\\")) {
                throw new IllegalArgumentException("Invalid CLI catalog text");
            }
            output.append("@bhash_cli_catalog = private constant [").append(catalog.length() + 1)
                  .append(" x i8] c\"").append(catalog.replace("\n", "\\0A")).append("\\00\"\n");
            primitives.put("पीकेसूचीपाठ", """
                i64 () {
                  %address = ptrtoint ptr @bhash_cli_catalog to i64
                  ret i64 %address
                }
                """);
        }
        var seen = new HashSet<Integer>();
        while (!queue.isEmpty()) {
            int id = queue.remove();
            if (!seen.add(id)) continue;
            String function = functions.get(id);
            if (function == null) throw new IllegalStateException("Unsupported Bhash function " + names.get(id));
            String primitive = primitives.get(names.get(id));
            if (primitive != null) {
                int split = primitive.indexOf(' ');
                output.append(symbols.containsKey(id) ? "define " : "define internal ").append(primitive, 0, split)
                      .append(" @bfn").append(id).append(primitive.substring(split + 1));
                var references = REFERENCE.matcher(primitive);
                while (references.find()) queue.add(Integer.parseInt(references.group(1)));
                continue;
            }
            function = scalarBody(function, names.get(id));
            var references = REFERENCE.matcher(function);
            while (references.find()) queue.add(Integer.parseInt(references.group(1)));
            if (symbols.containsKey(id)) function = function.replaceFirst("^define internal ", "define ");
            output.append(function).append('\n');
        }

        String result = REFERENCE.matcher(output).replaceAll(match -> {
            String symbol = symbols.get(Integer.parseInt(match.group(1)));
            return symbol == null ? match.group() : "@" + symbol;
        });
        // The adapter translates the logical Linux calls, including clock_gettime.
        if (arm64) result = result.replace("@bhash_linux_syscall", "@bhash_linux_arm64");
        Files.writeString(Path.of(args[2]), result);
    }

    private static int functionId(Map<Integer, String> names, String name) {
        return names.entrySet().stream().filter(entry -> entry.getValue().equals(name))
            .findFirst().orElseThrow(() -> new IllegalStateException("Missing function " + name)).getKey();
    }

    // Windows x64 places integer and pointer arguments in the same eight-byte
    // ABI slots. The return kind preserves pointer width and 32-bit signedness.
    private static void addWindowsImports(ArrayList<SourceFile> sources,
            Map<String, String> primitives, StringBuilder declarations) throws Exception {
        var stubs = new StringBuilder();
        for (String line : Files.readAllLines(Path.of("tools/winapi.txt"))) {
            if (line.isBlank() || line.startsWith("#")) continue;
            var parts = line.split("\\s+");
            String symbol = parts[0];
            String name = parts[1];
            String kind = parts[2];
            int arity = Integer.parseInt(parts[3]);
            String returns = kind.equals("void") ? "void" : kind.equals("wide") ? "i64" : "i32";
            var arguments = new ArrayList<String>();
            var types = new ArrayList<String>();
            var bhashParameters = new ArrayList<String>();
            for (int i = 0; i < arity; i++) {
                arguments.add("i64 %arg" + i);
                types.add("i64");
                bhashParameters.add("कखगघङचछज".substring(i, i + 1) + ": पूर्णांक");
            }
            String params = String.join(", ", arguments);
            declarations.append("declare dllimport ").append(returns).append(" @").append(symbol)
                .append('(').append(String.join(", ", types)).append(")\n");
            stubs.append("फलन ").append(name).append('(').append(String.join(", ", bhashParameters))
                .append(") -> पूर्णांक { लौटाओ 0; }\n");
            String call = "call " + returns + " @" + symbol + "(" + params + ")\n";
            String body = switch (kind) {
                case "void" -> "  " + call + "  ret i64 0\n";
                case "wide" -> "  %result = " + call + "  ret i64 %result\n";
                case "signed", "unsigned" -> "  %raw = " + call + "  %result = "
                    + (kind.equals("signed") ? "sext" : "zext") + " i32 %raw to i64\n  ret i64 %result\n";
                default -> throw new IllegalArgumentException("Unsupported Windows return kind " + kind);
            };
            primitives.put(name, "i64 (" + params + ") {\n" + body + "}\n");
        }
        sources.add(new SourceFile("winapi.bhash", stubs.toString()));
    }

    private static String scalarBody(String function, String name) {
        if (!function.contains("call void @bh_roots_push(ptr %frame, ptr %roots, i64 0)")) {
            throw new IllegalStateException("Managed Bhash function in static library: " + name);
        }
        String scalar = function.lines().filter(line ->
            !line.contains("alloca %TraceFrame") &&
            !line.contains("alloca %RootFrame") &&
            !line.contains("call void @bh_trace_") &&
            !line.contains("call void @bh_roots_")
        ).collect(Collectors.joining("\n"));
        var globals = GLOBAL.matcher(scalar);
        while (globals.find()) {
            if (!globals.group(1).matches("bfn[0-9]+")) {
                throw new IllegalStateException("Unsupported runtime reference in " + name + ": " + globals.group());
            }
        }
        return scalar;
    }
}
