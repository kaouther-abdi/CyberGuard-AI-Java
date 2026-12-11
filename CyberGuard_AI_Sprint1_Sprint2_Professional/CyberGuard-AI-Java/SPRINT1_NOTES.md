# Sprint 1 — User Interface & Functional Backend Foundations

| Requirement | Implementation | How to verify |
|---|---|---|
| Java desktop GUI | JavaFX application in `app/CyberGuardApplication.java`, styled by `src/main/resources/styles/app.css` | Run `run-windows.bat`; inspect the URL, Message, File, Batch, History and Performance tabs |
| Single URL/message input | URL Scanner and Message Analyzer tabs | Paste a value and start the scan |
| CSV batch loading | `service/CsvInputService.java`; Import CSV button in Batch Scanner | Import a `.csv` file with `type,input` or `content` headers, or a headerless one-column file |
| Modular backend | `ThreatAnalysisService`, `RiskScorer`, `CsvInputService`, `BatchScanService`, `HistoryService` | Backend services are separate from JavaFX controls |
| Results and risk levels | `ScanResult`; result details and batch table | Scan safe and suspicious samples; inspect score, classification and explanation |
| Progress indicators | JavaFX `Task` progress for single/background work and per-row + overall progress for batches | Run a batch with simulated latency |
| Responsive interface | Scans run off the JavaFX Application Thread | Start a scan and interact with other controls; cancel it |
| Input/error handling | Empty input and malformed/unsupported URLs become `NOT VERIFIED`; missing files, invalid CSV, oversized files and scan exceptions are handled | Try empty values, `https://`, `ftp://example.com`, a missing file and a malformed CSV |
| Detection approach | Local rule-based detection for URL structure, protocol, IP hosts, suspicious terms, phishing phrases, credential requests and embedded URLs | Review `ThreatAnalysisService.java` and test cases |

## CSV format

Recommended format:

```csv
type,input
URL,https://example.com/login
MESSAGE,"Urgent, please verify your account"
```

The parser also accepts a one-column CSV with no header. Quoted commas, escaped double quotes and quoted line breaks are supported. Maximum CSV size: 10 MB.
