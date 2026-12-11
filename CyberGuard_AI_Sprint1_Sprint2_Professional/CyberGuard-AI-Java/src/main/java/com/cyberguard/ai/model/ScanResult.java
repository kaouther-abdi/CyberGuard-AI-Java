package com.cyberguard.ai.model;
import java.time.Instant;
public record ScanResult(String type,String input,int score,String classification,String summary,String sha256,Instant scannedAt) {}
