package com.cyberguard.ai.service;

import com.cyberguard.ai.model.BatchInput;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Reads CSV batch inputs without coupling file parsing to the JavaFX interface. */
public final class CsvInputService {
    public List<BatchInput> read(Path file) throws IOException {
        if (file == null || !Files.isRegularFile(file)) throw new IOException("CSV file does not exist.");
        if (!file.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".csv"))
            throw new IOException("Please choose a .csv file.");
        if (Files.size(file) > 10L * 1024 * 1024) throw new IOException("CSV file exceeds the 10 MB limit.");
        String content = Files.readString(file, StandardCharsets.UTF_8);
        if (!content.isEmpty() && content.charAt(0) == '\ufeff') content = content.substring(1);
        List<List<String>> records = parse(content);
        if (records.isEmpty()) throw new IOException("The CSV file is empty.");

        List<String> header = records.get(0).stream().map(CsvInputService::normalize).toList();
        int typeCol = find(header, "type", "kind", "category");
        int inputCol = find(header, "input", "text", "content", "url", "message", "value");
        boolean hasHeader = inputCol >= 0 || typeCol >= 0;
        if (hasHeader && inputCol < 0) {
            for (int i = 0; i < header.size(); i++) if (i != typeCol) { inputCol = i; break; }
        }
        int start = hasHeader ? 1 : 0;
        if (inputCol < 0) inputCol = 0;

        List<BatchInput> result = new ArrayList<>();
        for (int row = start; row < records.size(); row++) {
            List<String> cells = records.get(row);
            if (cells.stream().allMatch(String::isBlank)) continue;
            if (inputCol >= cells.size()) continue;
            String value = cells.get(inputCol).trim();
            if (value.isEmpty()) continue;
            String type = typeCol >= 0 && typeCol < cells.size() ? cells.get(typeCol).trim().toLowerCase(Locale.ROOT) : "";
            BatchInput.Kind kind = switch (type) {
                case "url", "link", "website" -> BatchInput.Kind.URL;
                case "message", "sms", "email", "text" -> BatchInput.Kind.MESSAGE;
                default -> BatchInput.auto(value).kind();
            };
            result.add(new BatchInput(kind, value));
        }
        if (result.isEmpty()) throw new IOException("No usable URL or message rows were found in this CSV.");
        return List.copyOf(result);
    }

    private static int find(List<String> headers, String... names) {
        for (int i = 0; i < headers.size(); i++) for (String name : names)
            if (headers.get(i).equals(name)) return i;
        return -1;
    }

    private static String normalize(String value) {
        return value.trim().toLowerCase(Locale.ROOT).replace("_", "").replace(" ", "");
    }

    /** Small RFC-4180 reader: quoted commas, escaped quotes and line breaks are supported. */
    static List<List<String>> parse(String text) throws IOException {
        List<List<String>> rows = new ArrayList<>();
        List<String> row = new ArrayList<>();
        StringBuilder cell = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (quoted) {
                if (ch == '"') {
                    if (i + 1 < text.length() && text.charAt(i + 1) == '"') { cell.append('"'); i++; }
                    else quoted = false;
                } else cell.append(ch);
            } else if (ch == '"' && cell.length() == 0) quoted = true;
            else if (ch == ',') { row.add(cell.toString()); cell.setLength(0); }
            else if (ch == '\n' || ch == '\r') {
                if (ch == '\r' && i + 1 < text.length() && text.charAt(i + 1) == '\n') i++;
                row.add(cell.toString()); cell.setLength(0);
                if (!(row.size() == 1 && row.get(0).isEmpty())) rows.add(List.copyOf(row));
                row.clear();
            } else cell.append(ch);
        }
        if (quoted) throw new IOException("Malformed CSV: an opening quote was not closed.");
        if (cell.length() > 0 || !row.isEmpty()) { row.add(cell.toString()); rows.add(List.copyOf(row)); }
        return rows;
    }
}
