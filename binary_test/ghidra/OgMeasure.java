/* Ghidra post-script: decompiles every function of the program being analysed and dumps structural metrics as JSON plus the raw decompiled C.
   It is run by analyzeHeadless as: -postScript OgMeasure.java <outDir> <tag> [perFunctionTimeoutSeconds]
   The JSON carries what only Ghidra can answer (how many functions it found, which ones the decompiler refused, how many C lines each produced, and the cyclomatic complexity of each decompiled function's p-code CFG); the C dump lets the dispatcher-loop detector in measure.py be re-run and re-tuned without paying for another analysis.
   Metrics are deliberately raw here: no averaging, no filtering, no thresholds. Aggregation belongs to measure.py so that the expensive half of the pipeline never has to re-run when the cheap half changes. */

import java.io.File;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeBlockBasic;
import ghidra.program.model.symbol.FlowType;

public class OgMeasure extends GhidraScript {

    /* One record per function Ghidra's auto-analysis found. Fields stay nullable so that a function the decompiler gave up on is reported as a failure with its reason rather than silently dropped. */
    private static final class Rec {
        String name;
        String addr;
        boolean thunk;
        boolean external;
        long bodyBytes;
        int instructions;
        boolean jumpStub;
        boolean ok;
        String error;
        int cLines;
        int blocks = -1;
        int edges = -1;
        int decisions = -1;
        int cyclomatic = -1;
        double seconds;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            println("OgMeasure: usage: <outDir> <tag> [timeoutSeconds]");
            return;
        }
        File outDir = new File(args[0]);
        outDir.mkdirs();
        String tag = args[1];
        int timeout = args.length > 2 ? Integer.parseInt(args[2]) : 120;

        DecompInterface decomp = new DecompInterface();
        decomp.setOptions(new DecompileOptions());
        decomp.toggleCCode(true);
        decomp.toggleSyntaxTree(true);
        decomp.setSimplificationStyle("decompile");
        boolean opened = decomp.openProgram(currentProgram);

        FunctionManager fm = currentProgram.getFunctionManager();
        List<Rec> recs = new ArrayList<Rec>();
        PrintWriter cOut = new PrintWriter(new File(outDir, tag + ".c"), "UTF-8");
        long wall0 = System.nanoTime();

        FunctionIterator it = fm.getFunctions(true);
        while (it.hasNext()) {
            if (monitor.isCancelled()) {
                break;
            }
            Function f = it.next();
            Rec r = new Rec();
            r.name = f.getName();
            r.addr = f.getEntryPoint().toString();
            r.thunk = f.isThunk();
            r.external = f.isExternal();
            r.bodyBytes = f.getBody().getNumAddresses();
            classifyBody(f, r);
            long t0 = System.nanoTime();
            if (!opened) {
                r.ok = false;
                r.error = "decompiler failed to open program: " + decomp.getLastMessage();
            }
            else {
                DecompileResults res = null;
                try {
                    res = decomp.decompileFunction(f, timeout, monitor);
                }
                catch (Throwable t) {
                    r.error = "exception: " + t.toString();
                }
                if (res == null) {
                    r.ok = false;
                    if (r.error == null) {
                        r.error = "no results";
                    }
                }
                else if (!res.decompileCompleted() || res.getDecompiledFunction() == null) {
                    r.ok = false;
                    r.error = res.getErrorMessage() == null ? "decompile did not complete"
                            : res.getErrorMessage();
                }
                else {
                    r.ok = true;
                    String c = res.getDecompiledFunction().getC();
                    r.cLines = countLines(c);
                    /* Cyclomatic complexity over the decompiled function's own basic blocks, not the listing's: E - N + 2 on the p-code control flow graph the decompiler actually produced, which is the graph a reverse engineer reads. */
                    HighFunction hf = res.getHighFunction();
                    if (hf != null) {
                        ArrayList<PcodeBlockBasic> blocks = hf.getBasicBlocks();
                        int n = blocks.size();
                        int e = 0;
                        int d = 0;
                        for (PcodeBlockBasic b : blocks) {
                            int out = b.getOutSize();
                            e += out;
                            /* Decision points, not the bare E - N + 2: the p-code CFG has no virtual exit node, so every return block contributes a sink and the textbook formula collapses a seven-arm switch to 1. Counting the extra way out of each branching block gives McCabe's number back for a multiple-exit graph, and an n-way switch counts n - 1 the way a reader experiences it. */
                            if (out > 1) {
                                d += out - 1;
                            }
                        }
                        r.blocks = n;
                        r.edges = e;
                        r.decisions = d;
                        r.cyclomatic = 1 + d;
                    }
                    cOut.println("// ==== OGFUNC " + r.addr + " " + r.name);
                    cOut.print(c);
                    if (!c.endsWith("\n")) {
                        cOut.println();
                    }
                    cOut.println("// ==== OGEND " + r.addr);
                }
            }
            r.seconds = (System.nanoTime() - t0) / 1e9;
            recs.add(r);
        }
        double decompSeconds = (System.nanoTime() - wall0) / 1e9;
        cOut.close();
        decomp.dispose();

        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"tag\": ").append(q(tag)).append(",\n");
        sb.append("  \"program\": ").append(q(currentProgram.getName())).append(",\n");
        sb.append("  \"executable_path\": ").append(q(currentProgram.getExecutablePath())).append(",\n");
        sb.append("  \"executable_md5\": ").append(q(currentProgram.getExecutableMD5())).append(",\n");
        sb.append("  \"language\": ").append(q(currentProgram.getLanguageID().getIdAsString())).append(",\n");
        sb.append("  \"compiler_spec\": ").append(q(currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString())).append(",\n");
        sb.append("  \"function_count\": ").append(fm.getFunctionCount()).append(",\n");
        sb.append("  \"decompiler_opened\": ").append(opened).append(",\n");
        sb.append("  \"decompile_seconds\": ").append(fmt(decompSeconds)).append(",\n");
        sb.append("  \"functions\": [\n");
        for (int i = 0; i < recs.size(); i++) {
            Rec r = recs.get(i);
            sb.append("    {");
            sb.append("\"name\": ").append(q(r.name));
            sb.append(", \"addr\": ").append(q(r.addr));
            sb.append(", \"thunk\": ").append(r.thunk);
            sb.append(", \"external\": ").append(r.external);
            sb.append(", \"body_bytes\": ").append(r.bodyBytes);
            sb.append(", \"instructions\": ").append(r.instructions);
            sb.append(", \"jump_stub\": ").append(r.jumpStub);
            sb.append(", \"ok\": ").append(r.ok);
            sb.append(", \"error\": ").append(q(r.error));
            sb.append(", \"c_lines\": ").append(r.cLines);
            sb.append(", \"blocks\": ").append(r.blocks);
            sb.append(", \"edges\": ").append(r.edges);
            sb.append(", \"decisions\": ").append(r.decisions);
            sb.append(", \"cyclomatic\": ").append(r.cyclomatic);
            sb.append(", \"seconds\": ").append(fmt(r.seconds));
            sb.append("}");
            if (i + 1 < recs.size()) {
                sb.append(",");
            }
            sb.append("\n");
        }
        sb.append("  ]\n}\n");

        PrintWriter jOut = new PrintWriter(new File(outDir, tag + ".json"), "UTF-8");
        jOut.print(sb.toString());
        jOut.close();
        println("OgMeasure: wrote " + new File(outDir, tag + ".json").getAbsolutePath()
                + " (" + recs.size() + " functions, " + fmt(decompSeconds) + "s decompiling)");
    }

    /* Control flow flattening and the trampoline pass both move a function's body elsewhere and leave a jump behind at the old address. Ghidra marks some of those leftovers as thunks and not others, depending on the architecture, and where it does not, it decompiles the jump target's whole body under the old address as well as the new one, so the same code is counted twice. Recognising a body that is nothing but one unconditional jump makes the two architectures comparable and keeps relocated code from being counted once per entry point. */
    private void classifyBody(Function f, Rec r) {
        InstructionIterator ii = currentProgram.getListing().getInstructions(f.getBody(), true);
        int n = 0;
        int jumps = 0;
        boolean disqualified = false;
        while (ii.hasNext()) {
            Instruction ins = ii.next();
            n++;
            FlowType ft = ins.getFlowType();
            if (ft.isCall() || ft.isConditional()) {
                disqualified = true;
            }
            else if (ft.isJump()) {
                jumps++;
            }
        }
        r.instructions = n;
        r.jumpStub = !disqualified && jumps == 1 && n > 0 && n <= 5;
    }

    private static int countLines(String s) {
        if (s == null || s.isEmpty()) {
            return 0;
        }
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == '\n') {
                n++;
            }
        }
        if (s.charAt(s.length() - 1) != '\n') {
            n++;
        }
        return n;
    }

    private static String fmt(double d) {
        return String.format("%.3f", d);
    }

    /* Hand-rolled because a post-script must not depend on a JSON library being on Ghidra's classpath; null becomes a JSON null so that a missing value is never confused with an empty string. */
    private static String q(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20 || c > 0x7e) {
                        b.append(String.format("\\u%04x", (int) c));
                    }
                    else {
                        b.append(c);
                    }
            }
        }
        return b.append('"').toString();
    }
}
