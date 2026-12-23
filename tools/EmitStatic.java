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

/** Adapts the Bhash scalar LLVM backend to a runtime-free Linux static library. */
class EmitStatic {
    private static final String TARGET = "x86_64-unknown-linux-gnu";
    private static final Pattern FUNCTION = Pattern.compile(
            "(?ms)^define internal (?:i64|i1|void) @bfn(\\d+)\\([^\\n]*\\n.*?^}");
    private static final Pattern REFERENCE = Pattern.compile("@bfn(\\d+)\\b");
    private static final Pattern GLOBAL = Pattern.compile("@([A-Za-z0-9_.]+)");

    // Target lowering for the signatures in memory.bhash. The clock primitive
    // uses Linux x86-64's two 64-bit timespec fields and CLOCK_REALTIME = 0.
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
        var library = ManagedEmitter.libraryCore(sources, NativeExports.read(Path.of(args[1])));
        var ir = LlvmEmitter.emit(library.program(), "", false, "{}");
        if (!ir.contains("target triple = \"" + TARGET + "\"")) {
            throw new IllegalStateException("Run the Bhash compiler on Linux x86-64");
        }

        var functions = new HashMap<Integer, String>();
        var matches = FUNCTION.matcher(ir);
        while (matches.find()) functions.put(Integer.parseInt(matches.group(1)), matches.group());
        var names = new HashMap<Integer, String>();
        for (var function : library.program().functions()) names.put(function.id(), function.name());
        var symbols = new HashMap<Integer, String>();
        var queue = new ArrayDeque<Integer>();
        for (var export : library.exports()) {
            symbols.put(export.function().id(), export.symbol());
            queue.add(export.function().id());
        }

        var output = new StringBuilder("""
            target triple = "x86_64-unknown-linux-gnu"
            declare hidden i64 @bhash_linux_syscall(i64, i64, i64, i64, i64, i64, i64)
            """);
        var seen = new HashSet<Integer>();
        while (!queue.isEmpty()) {
            int id = queue.remove();
            if (!seen.add(id)) continue;
            String function = functions.get(id);
            if (function == null) throw new IllegalStateException("Unsupported Bhash function " + names.get(id));
            String primitive = PRIMITIVES.get(names.get(id));
            if (primitive != null) {
                int split = primitive.indexOf(' ');
                output.append("define internal ").append(primitive, 0, split)
                      .append(" @bfn").append(id).append(primitive.substring(split + 1));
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
        Files.writeString(Path.of(args[2]), result);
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
