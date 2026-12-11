package com.cyberguard.ai.model;

/** One item of a batch: either a URL or a text message. */
public record BatchInput(Kind kind, String text) {

    public enum Kind { URL, MESSAGE }

    /** Auto-detect: a single token without spaces is treated as a URL, anything else as a message. */
    public static BatchInput auto(String line) {
        String t = line == null ? "" : line.trim();
        return new BatchInput(t.matches("\\S+") ? Kind.URL : Kind.MESSAGE, t);
    }
}
