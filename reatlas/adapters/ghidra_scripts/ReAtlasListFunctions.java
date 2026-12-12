// Export analyzed functions with addresses, sizes, xrefs, callees, and relevance scores as JSON.
// Native Ghidra 12.2 + JDK 25 GhidraScript (writes directly to output JSON file, never stdout).
// Named `ReAtlasListFunctions.java` to avoid colliding with Ghidra 12.2's built-in
// `Ghidra/Features/FunctionID/ghidra_scripts/ListFunctions.java`.
// @category ReAtlas

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class ReAtlasListFunctions extends GhidraScript {

    private static final String[] SUSPICIOUS_TOKENS = new String[] {
        "virtualalloc", "virtualprotect", "writeprocessmemory", "createremotethread",
        "ntunmapviewofsection", "setthreadcontext", "resumethread", "openprocess",
        "loadlibrary", "getprocaddress", "createprocess", "shellexecute", "winexec",
        "internetopen", "internetconnect", "httpopenrequest", "winhttp", "wsastartup",
        "connect", "send", "recv", "urldownload", "regsetvalue", "regcreatekey",
        "cryptencrypt", "cryptdecrypt", "bcrypt", "isdebuggerpresent",
        "checkremotedebuggerpresent", "ntqueryinformationprocess", "gettickcount"
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args == null || args.length < 1 || args[0] == null || args[0].trim().isEmpty()) {
            throw new IllegalArgumentException("ReAtlasListFunctions.java requires <output_json_path> as arg[0].");
        }
        Path outputPath = Paths.get(args[0].trim());
        if (outputPath.getParent() != null) {
            Files.createDirectories(outputPath.getParent());
        }

        Set<Address> entryPoints = new HashSet<>();
        AddressIterator epIt = currentProgram.getSymbolTable().getExternalEntryPointIterator();
        while (epIt != null && epIt.hasNext()) {
            entryPoints.add(epIt.next());
        }

        ReferenceManager refMgr = currentProgram.getReferenceManager();
        FunctionIterator fnIt = currentProgram.getFunctionManager().getFunctions(true);

        List<String> fnJsonRows = new ArrayList<>();
        int count = 0;

        while (fnIt != null && fnIt.hasNext() && !monitor.isCancelled()) {
            Function fn = fnIt.next();
            if (fn == null) {
                continue;
            }
            Address entry = fn.getEntryPoint();
            String addrHex = formatAddress(entry);
            String name = fn.getName() != null ? fn.getName() : ("FUN_" + Long.toHexString(entry.getOffset()));
            long size = (fn.getBody() != null) ? fn.getBody().getNumAddresses() : 0L;
            boolean isExternal = fn.isExternal();
            boolean isThunk = fn.isThunk();
            String lowName = name.toLowerCase(Locale.ROOT);
            boolean isEntry = entryPoints.contains(entry)
                || lowName.equals("entry")
                || lowName.equals("main")
                || lowName.equals("wmain")
                || lowName.equals("winmain")
                || lowName.equals("wwinmain")
                || lowName.equals("dllmain")
                || lowName.equals("_start");

            int xrefsIn = 0;
            ReferenceIterator inIt = refMgr.getReferencesTo(entry);
            while (inIt != null && inIt.hasNext() && xrefsIn < 5000) {
                inIt.next();
                xrefsIn++;
            }

            Set<Function> calledFns = fn.getCalledFunctions(monitor);
            Set<Function> callingFns = fn.getCallingFunctions(monitor);
            int calleesCount = (calledFns != null) ? calledFns.size() : 0;
            int callersCount = (callingFns != null) ? callingFns.size() : 0;

            List<String> suspiciousCallees = new ArrayList<>();
            if (calledFns != null) {
                for (Function callee : calledFns) {
                    if (callee == null || callee.getName() == null) {
                        continue;
                    }
                    String cName = callee.getName();
                    String cLow = cName.toLowerCase(Locale.ROOT);
                    for (String tok : SUSPICIOUS_TOKENS) {
                        if (cLow.contains(tok)) {
                            suspiciousCallees.add(cName);
                            break;
                        }
                    }
                    if (suspiciousCallees.size() >= 12) {
                        break;
                    }
                }
            }

            double score;
            if (isExternal) {
                score = 0.05;
            } else {
                score = 0.5;
                if (isEntry) {
                    score += 4.0;
                }
                score += Math.min(size / 64.0, 5.0);
                score += Math.min(xrefsIn * 0.35, 3.5);
                score += Math.min(calleesCount * 0.45, 4.0);
                score += Math.min(suspiciousCallees.size() * 2.5, 10.0);
                if (isThunk) {
                    score = Math.max(0.1, score - 2.0);
                }
            }
            double roundedScore = Math.round(score * 100.0) / 100.0;

            String sig = "";
            try {
                sig = fn.getPrototypeString(false, false);
            } catch (Exception ignored) {
                sig = name + "()";
            }

            StringBuilder row = new StringBuilder(256);
            row.append("{");
            row.append("\"unit_id\":").append(jsonStr(addrHex)).append(",");
            row.append("\"address\":").append(jsonStr(addrHex)).append(",");
            row.append("\"name\":").append(jsonStr(name)).append(",");
            row.append("\"size\":").append(size).append(",");
            row.append("\"is_external\":").append(isExternal).append(",");
            row.append("\"is_thunk\":").append(isThunk).append(",");
            row.append("\"is_entry\":").append(isEntry).append(",");
            row.append("\"xrefs_in\":").append(xrefsIn).append(",");
            row.append("\"callees_count\":").append(calleesCount).append(",");
            row.append("\"callers_count\":").append(callersCount).append(",");
            row.append("\"suspicious_callees\":").append(jsonStrArray(suspiciousCallees)).append(",");
            row.append("\"signature\":").append(jsonStr(sig)).append(",");
            row.append("\"relevance_score\":").append(roundedScore);
            row.append("}");
            fnJsonRows.add(row.toString());
            count++;
        }

        String programName = currentProgram.getName() != null ? currentProgram.getName() : "";
        String langId = currentProgram.getLanguageID() != null ? currentProgram.getLanguageID().toString() : "";
        String imageBase = formatAddress(currentProgram.getImageBase());

        try (BufferedWriter writer = Files.newBufferedWriter(outputPath, StandardCharsets.UTF_8)) {
            writer.write("{\n");
            writer.write("  \"program_name\": " + jsonStr(programName) + ",\n");
            writer.write("  \"language_id\": " + jsonStr(langId) + ",\n");
            writer.write("  \"image_base\": " + jsonStr(imageBase) + ",\n");
            writer.write("  \"function_count\": " + count + ",\n");
            writer.write("  \"functions\": [\n");
            for (int i = 0; i < fnJsonRows.size(); i++) {
                writer.write("    ");
                writer.write(fnJsonRows.get(i));
                if (i + 1 < fnJsonRows.size()) {
                    writer.write(",");
                }
                writer.write("\n");
            }
            writer.write("  ]\n");
            writer.write("}\n");
        } catch (IOException ioe) {
            throw new IOException("Failed writing ReAtlasListFunctions JSON output to " + outputPath, ioe);
        }
    }

    private static String formatAddress(Address addr) {
        if (addr == null) {
            return "0x0";
        }
        return "0x" + Long.toHexString(addr.getOffset());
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
}
