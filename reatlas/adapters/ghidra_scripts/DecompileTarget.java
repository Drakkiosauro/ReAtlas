// On-demand decompilation, disassembly, xrefs, callees, and referenced strings for a single function.
// Native Ghidra 12.2 + JDK 25 GhidraScript (writes clean JSON to args[0], never stdout).
// Args:
//   args[0]: output JSON path
//   args[1]: target unit_id (hex address e.g. 0x140001000, 'entry'/'entry0', or function name)
//   args[2]: optional mode ("both" | "decompile" | "disasm" | "xrefs"), default "both"
//   args[3]: optional decompiler timeout seconds, default "45"
// @category ReAtlas

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;

public class DecompileTarget extends GhidraScript {

    private static final int MAX_DISASM_INSNS = 4000;
    private static final int MAX_XREFS_IN = 200;
    private static final int MAX_XREFS_OUT = 300;
    private static final int MAX_STRINGS_REF = 200;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args == null || args.length < 2) {
            throw new IllegalArgumentException(
                "DecompileTarget.java requires <output_json_path> and <unit_id>."
            );
        }
        Path outputPath = Paths.get(args[0].trim());
        String targetQuery = args[1].trim();
        String mode = (args.length >= 3 && args[2] != null && !args[2].trim().isEmpty())
            ? args[2].trim().toLowerCase(Locale.ROOT)
            : "both";
        int decompTimeout = 45;
        if (args.length >= 4 && args[3] != null && !args[3].trim().isEmpty()) {
            try {
                decompTimeout = Math.max(5, Math.min(180, Integer.parseInt(args[3].trim())));
            } catch (NumberFormatException ignored) {
                decompTimeout = 45;
            }
        }

        if (outputPath.getParent() != null) {
            Files.createDirectories(outputPath.getParent());
        }

        String programName = currentProgram.getName() != null ? currentProgram.getName() : "";
        String langId = currentProgram.getLanguageID() != null ? currentProgram.getLanguageID().toString() : "";

        Function fn = resolveTargetFunction(targetQuery);
        if (fn == null) {
            writeNotFound(outputPath, programName, langId, targetQuery);
            return;
        }

        String fnName = fn.getName() != null ? fn.getName() : formatAddress(fn.getEntryPoint());
        String fnAddr = formatAddress(fn.getEntryPoint());
        long fnSize = (fn.getBody() != null) ? fn.getBody().getNumAddresses() : 0L;
        String sig = "";
        try {
            sig = fn.getPrototypeString(false, false);
        } catch (Exception ignored) {
            sig = fnName + "()";
        }

        boolean wantDecomp = mode.equals("both") || mode.equals("decompile");
        boolean wantDisasm = mode.equals("both") || mode.equals("disasm");

        List<String> pseudocodeLines = new ArrayList<>();
        String decompError = "";
        if (wantDecomp) {
            DecompInterface decomp = new DecompInterface();
            try {
                DecompileOptions opts = new DecompileOptions();
                decomp.setOptions(opts);
                decomp.toggleCCode(true);
                decomp.toggleSyntaxTree(false);
                if (decomp.openProgram(currentProgram)) {
                    DecompileResults res = decomp.decompileFunction(fn, decompTimeout, monitor);
                    if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                        String cCode = res.getDecompiledFunction().getC();
                        if (cCode != null) {
                            String[] lines = cCode.split("\\r?\\n", -1);
                            for (String ln : lines) {
                                pseudocodeLines.add(ln);
                            }
                        }
                    } else {
                        decompError = (res != null && res.getErrorMessage() != null)
                            ? res.getErrorMessage()
                            : "Decompilation did not complete.";
                    }
                } else {
                    decompError = "DecompInterface failed to open program.";
                }
            } finally {
                decomp.dispose();
            }
        }

        List<String> disasmRows = new ArrayList<>();
        List<String> xrefsOutRows = new ArrayList<>();
        Map<String, String> stringsReferenced = new LinkedHashMap<>();

        ReferenceManager refMgr = currentProgram.getReferenceManager();
        if (fn.getBody() != null) {
            InstructionIterator insnIt = currentProgram.getListing().getInstructions(fn.getBody(), true);
            int insnCount = 0;
            while (insnIt != null && insnIt.hasNext() && !monitor.isCancelled()) {
                Instruction insn = insnIt.next();
                if (insn == null) {
                    continue;
                }
                String iAddr = formatAddress(insn.getAddress());
                if (wantDisasm && insnCount < MAX_DISASM_INSNS) {
                    String hexBytes = "";
                    try {
                        hexBytes = bytesToHex(insn.getBytes());
                    } catch (Exception ignored) {
                        hexBytes = "";
                    }
                    String disasmText = insn.toString();
                    String mnemonic = insn.getMnemonicString() != null ? insn.getMnemonicString() : "";
                    StringBuilder drow = new StringBuilder(160);
                    drow.append("{");
                    drow.append("\"address\":").append(jsonStr(iAddr)).append(",");
                    drow.append("\"bytes\":").append(jsonStr(hexBytes)).append(",");
                    drow.append("\"mnemonic\":").append(jsonStr(mnemonic)).append(",");
                    drow.append("\"disasm\":").append(jsonStr(disasmText));
                    drow.append("}");
                    disasmRows.add(drow.toString());
                    insnCount++;
                }

                Reference[] refsFrom = insn.getReferencesFrom();
                if (refsFrom != null) {
                    for (Reference ref : refsFrom) {
                        if (ref == null || ref.getToAddress() == null) {
                            continue;
                        }
                        Address toAddr = ref.getToAddress();
                        String toAddrHex = formatAddress(toAddr);
                        String refType = ref.getReferenceType() != null ? ref.getReferenceType().getName() : "";

                        if (xrefsOutRows.size() < MAX_XREFS_OUT) {
                            Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(toAddr);
                            String symName = sym != null ? sym.getName() : "";
                            StringBuilder xrow = new StringBuilder(128);
                            xrow.append("{");
                            xrow.append("\"from\":").append(jsonStr(iAddr)).append(",");
                            xrow.append("\"to\":").append(jsonStr(toAddrHex)).append(",");
                            xrow.append("\"type\":").append(jsonStr(refType)).append(",");
                            xrow.append("\"symbol\":").append(jsonStr(symName));
                            xrow.append("}");
                            xrefsOutRows.add(xrow.toString());
                        }

                        if (stringsReferenced.size() < MAX_STRINGS_REF) {
                            Data data = currentProgram.getListing().getDefinedDataAt(toAddr);
                            if (data == null) {
                                data = currentProgram.getListing().getDefinedDataContaining(toAddr);
                            }
                            if (data != null && data.hasStringValue()) {
                                Object val = data.getValue();
                                if (val != null) {
                                    String sVal = val.toString();
                                    if (!sVal.isEmpty() && !stringsReferenced.containsKey(toAddrHex)) {
                                        if (sVal.length() > 300) {
                                            sVal = sVal.substring(0, 300);
                                        }
                                        stringsReferenced.put(toAddrHex, sVal);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        List<String> xrefsInRows = new ArrayList<>();
        ReferenceIterator inIt = refMgr.getReferencesTo(fn.getEntryPoint());
        while (inIt != null && inIt.hasNext() && xrefsInRows.size() < MAX_XREFS_IN) {
            Reference ref = inIt.next();
            if (ref == null || ref.getFromAddress() == null) {
                continue;
            }
            Address fromAddr = ref.getFromAddress();
            Function caller = currentProgram.getFunctionManager().getFunctionContaining(fromAddr);
            String callerName = caller != null ? caller.getName() : "";
            String refType = ref.getReferenceType() != null ? ref.getReferenceType().getName() : "";
            StringBuilder xrow = new StringBuilder(128);
            xrow.append("{");
            xrow.append("\"from\":").append(jsonStr(formatAddress(fromAddr))).append(",");
            xrow.append("\"type\":").append(jsonStr(refType)).append(",");
            xrow.append("\"from_function\":").append(jsonStr(callerName));
            xrow.append("}");
            xrefsInRows.add(xrow.toString());
        }

        List<String> calleeRows = new ArrayList<>();
        Set<Function> calledFns = fn.getCalledFunctions(monitor);
        if (calledFns != null) {
            for (Function callee : calledFns) {
                if (callee == null) {
                    continue;
                }
                StringBuilder crow = new StringBuilder(128);
                crow.append("{");
                crow.append("\"name\":").append(jsonStr(callee.getName())).append(",");
                crow.append("\"address\":").append(jsonStr(formatAddress(callee.getEntryPoint()))).append(",");
                crow.append("\"is_external\":").append(callee.isExternal());
                crow.append("}");
                calleeRows.add(crow.toString());
                if (calleeRows.size() >= 200) {
                    break;
                }
            }
        }

        List<String> stringRefRows = new ArrayList<>();
        for (Map.Entry<String, String> entry : stringsReferenced.entrySet()) {
            stringRefRows.add(
                "{\"address\":" + jsonStr(entry.getKey()) + ",\"value\":" + jsonStr(entry.getValue()) + "}"
            );
        }

        try (BufferedWriter writer = Files.newBufferedWriter(outputPath, StandardCharsets.UTF_8)) {
            writer.write("{\n");
            writer.write("  \"found\": true,\n");
            writer.write("  \"program_name\": " + jsonStr(programName) + ",\n");
            writer.write("  \"language_id\": " + jsonStr(langId) + ",\n");
            writer.write("  \"unit_id\": " + jsonStr(fnAddr) + ",\n");
            writer.write("  \"address\": " + jsonStr(fnAddr) + ",\n");
            writer.write("  \"name\": " + jsonStr(fnName) + ",\n");
            writer.write("  \"size\": " + fnSize + ",\n");
            writer.write("  \"signature\": " + jsonStr(sig) + ",\n");
            writer.write("  \"mode\": " + jsonStr(mode) + ",\n");
            writer.write("  \"decompile_error\": " + jsonStr(decompError) + ",\n");
            writer.write("  \"pseudocode_lines\": " + jsonStrArray(pseudocodeLines) + ",\n");
            writer.write("  \"disasm_lines\": " + jsonObjArray(disasmRows) + ",\n");
            writer.write("  \"xrefs_in\": " + jsonObjArray(xrefsInRows) + ",\n");
            writer.write("  \"xrefs_out\": " + jsonObjArray(xrefsOutRows) + ",\n");
            writer.write("  \"callees\": " + jsonObjArray(calleeRows) + ",\n");
            writer.write("  \"strings_referenced\": " + jsonObjArray(stringRefRows) + "\n");
            writer.write("}\n");
        } catch (IOException ioe) {
            throw new IOException("Failed writing DecompileTarget JSON output to " + outputPath, ioe);
        }
    }

    private Function resolveTargetFunction(String query) {
        String clean = query.trim();
        String low = clean.toLowerCase(Locale.ROOT);

        // 1. Handle common entry-point aliases (entry, entry0)
        if (low.equals("entry") || low.equals("entry0")) {
            Function byName = findFunctionByName("entry");
            if (byName != null) {
                return byName;
            }
            AddressIterator epIt = currentProgram.getSymbolTable().getExternalEntryPointIterator();
            while (epIt != null && epIt.hasNext()) {
                Address ep = epIt.next();
                Function fn = currentProgram.getFunctionManager().getFunctionAt(ep);
                if (fn == null) {
                    fn = currentProgram.getFunctionManager().getFunctionContaining(ep);
                }
                if (fn != null) {
                    return fn;
                }
            }
        }

        // 2. Try parsing as an address (0x... or hex digits)
        String hexCandidate = low.startsWith("0x") ? low.substring(2) : low;
        if (hexCandidate.matches("^[0-9a-f]{4,16}$")) {
            try {
                long offset = Long.parseUnsignedLong(hexCandidate, 16);
                Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
                Function fn = currentProgram.getFunctionManager().getFunctionAt(addr);
                if (fn == null) {
                    fn = currentProgram.getFunctionManager().getFunctionContaining(addr);
                }
                if (fn != null) {
                    return fn;
                }
            } catch (Exception ignored) {
                // Fall through to name lookup
            }
        }

        // 3. Exact or case-insensitive function name lookup
        Function exact = findFunctionByName(clean);
        if (exact != null) {
            return exact;
        }

        // 4. Strip common prefixes like sym. or fcn. (from radare2 unit_ids)
        if (low.startsWith("fcn.")) {
            String stripped = low.substring(4);
            if (stripped.matches("^[0-9a-f]{4,16}$")) {
                return resolveTargetFunction("0x" + stripped);
            }
        }
        if (low.startsWith("sym.")) {
            Function strippedFn = findFunctionByName(clean.substring(4));
            if (strippedFn != null) {
                return strippedFn;
            }
        }

        return null;
    }

    private Function findFunctionByName(String targetName) {
        Function caseInsensitive = null;
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it != null && it.hasNext()) {
            Function fn = it.next();
            if (fn == null || fn.getName() == null) {
                continue;
            }
            if (fn.getName().equals(targetName)) {
                return fn;
            }
            if (caseInsensitive == null && fn.getName().equalsIgnoreCase(targetName)) {
                caseInsensitive = fn;
            }
        }
        return caseInsensitive;
    }

    private static void writeNotFound(Path outputPath, String programName, String langId, String query) throws IOException {
        try (BufferedWriter writer = Files.newBufferedWriter(outputPath, StandardCharsets.UTF_8)) {
            writer.write("{\n");
            writer.write("  \"found\": false,\n");
            writer.write("  \"program_name\": " + jsonStr(programName) + ",\n");
            writer.write("  \"language_id\": " + jsonStr(langId) + ",\n");
            writer.write("  \"error\": " + jsonStr("Function or address not found: " + query) + ",\n");
            writer.write("  \"pseudocode_lines\": [],\n");
            writer.write("  \"disasm_lines\": [],\n");
            writer.write("  \"xrefs_in\": [],\n");
            writer.write("  \"xrefs_out\": [],\n");
            writer.write("  \"callees\": [],\n");
            writer.write("  \"strings_referenced\": []\n");
            writer.write("}\n");
        }
    }

    private static String formatAddress(Address addr) {
        if (addr == null) {
            return "0x0";
        }
        return "0x" + Long.toHexString(addr.getOffset());
    }

    private static String bytesToHex(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static String jsonStr(String value) {
        if (value == null) {
            return "\"\"";
        }
        StringBuilder sb = new StringBuilder(value.length() + 8);
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static String jsonStrArray(List<String> items) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) {
                sb.append(",");
            }
            sb.append(jsonStr(items.get(i)));
        }
        sb.append("]");
        return sb.toString();
    }

    private static String jsonObjArray(List<String> rawJsonObjects) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < rawJsonObjects.size(); i++) {
            if (i > 0) {
                sb.append(",");
            }
            sb.append(rawJsonObjects.get(i));
        }
        sb.append("]");
        return sb.toString();
    }
}
