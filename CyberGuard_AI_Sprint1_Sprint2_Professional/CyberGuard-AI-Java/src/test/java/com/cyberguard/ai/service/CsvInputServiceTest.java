package com.cyberguard.ai.service;

import com.cyberguard.ai.model.BatchInput;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class CsvInputServiceTest {
    @TempDir Path dir;
    private final CsvInputService service = new CsvInputService();

    @Test void readsTypedRowsAndHeaderNames() throws Exception {
        Path csv = dir.resolve("batch.csv");
        Files.writeString(csv, "type,input\nURL,https://example.com\nmessage,Please verify your account\n");
        var items = service.read(csv);
        assertEquals(2, items.size());
        assertEquals(BatchInput.Kind.URL, items.get(0).kind());
        assertEquals(BatchInput.Kind.MESSAGE, items.get(1).kind());
    }

    @Test void supportsQuotedCommasAndEscapedQuotes() throws Exception {
        Path csv = dir.resolve("quoted.csv");
        Files.writeString(csv, "content\n\"Urgent, please click \"\"verify\"\" now\"\n");
        var items = service.read(csv);
        assertEquals("Urgent, please click \"verify\" now", items.get(0).text());
    }

    @Test void rejectsMalformedCsvAndEmptyUsableRows() throws Exception {
        Path csv = dir.resolve("bad.csv");
        Files.writeString(csv, "input\n\"never closed\n");
        assertThrows(IOException.class, () -> service.read(csv));
        Files.writeString(csv, "input\n\n");
        assertThrows(IOException.class, () -> service.read(csv));
    }

    @Test void readsHeaderlessSingleColumnCsv() throws Exception {
        Path csv = dir.resolve("plain.csv");
        Files.writeString(csv, "https://example.com\nThis is a suspicious message\n");
        var items = service.read(csv);
        assertEquals(2, items.size());
        assertEquals(BatchInput.Kind.URL, items.get(0).kind());
        assertEquals(BatchInput.Kind.MESSAGE, items.get(1).kind());
    }
}
