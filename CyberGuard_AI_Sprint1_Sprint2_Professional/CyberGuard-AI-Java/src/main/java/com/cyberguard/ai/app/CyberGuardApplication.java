package com.cyberguard.ai.app;

import com.cyberguard.ai.model.BatchInput;
import com.cyberguard.ai.model.ItemStatus;
import com.cyberguard.ai.model.ScanResult;
import com.cyberguard.ai.service.*;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.FileChooser;
import javafx.stage.Stage;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.function.Function;

/**
 * JavaFX front end. Rule of the whole class: the FX thread only draws; every scan runs on a background thread
 * (Task or the batch thread pool) and reports back with Platform.runLater / Task callbacks.
 */
public class CyberGuardApplication extends Application {
    private static final int MAX_BATCH_ITEMS = 5000;
    private static final String LIGHT = "-fx-text-fill:#172338;", MUTED = "-fx-text-fill:#66758b;";

    private final ThreatAnalysisService analyzer = new ThreatAnalysisService();
    private final HistoryService history = new HistoryService();
    private final BatchScanService batchService = new BatchScanService(analyzer, history);

    private final Label status = new Label("Ready");
    private final ProgressBar footerBar = new ProgressBar(0);
    private Stage primaryStage;

    // batch state (FX thread only)
    private BatchScanService.BatchRun currentRun;

    @Override
    public void start(Stage stage) {
        primaryStage = stage;
        BorderPane root = new BorderPane();
        root.setPadding(new Insets(18));
        root.setStyle("-fx-background-color:#f3f6fb;");

        Label title = new Label("CYBERGUARD AI");
        title.setStyle(LIGHT + "-fx-font-size:26px;-fx-font-weight:bold;");
        Label sub = new Label("Desktop security inspection suite · multi-threaded · Java 21");
        sub.setStyle(MUTED);
        VBox head = new VBox(5, title, sub);
        head.setPadding(new Insets(0, 0, 16, 0));
        root.setTop(head);

        Runnable[] refreshHistory = new Runnable[1];
        Node historyNode = historyTab(r -> refreshHistory[0] = r);
        Tab historyTab = new Tab("History", historyNode);

        TabPane tabs = new TabPane(
                new Tab("URL Scanner", singleScanTab("URL threat inspection",
                        "Analyze URL structure, protocol, domain signals and suspicious indicators.",
                        "Paste a URL to inspect…", "Scan URL", text -> analyzer.scanUrl(text))),
                new Tab("Message Analyzer", singleScanTab("Message analysis",
                        "Inspect phishing language, credential requests and embedded URLs.",
                        "Paste email, SMS or message content…", "Analyze message", text -> analyzer.scanMessage(text))),
                new Tab("File Analyzer", fileTab()),
                new Tab("Batch Scanner", batchTab()),
                historyTab,
                new Tab("Performance Lab", performanceTab()));
        tabs.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);
        // The history is written by background threads, so refresh it whenever the user opens the tab.
        tabs.getSelectionModel().selectedItemProperty().addListener((o, a, t) -> {
            if (t == historyTab && refreshHistory[0] != null) refreshHistory[0].run();
        });
        root.setCenter(tabs);

        status.setStyle(LIGHT);
        footerBar.setPrefWidth(220);
        HBox footer = new HBox(12, status, footerBar);
        footer.setAlignment(Pos.CENTER_LEFT);
        footer.setPadding(new Insets(14, 0, 0, 0));
        root.setBottom(footer);

        Scene scene = new Scene(root, 1240, 820);
        var stylesheet = getClass().getResource("/styles/app.css");
        if (stylesheet != null) scene.getStylesheets().add(stylesheet.toExternalForm());
        stage.setTitle("CyberGuard AI");
        stage.setMinWidth(900);
        stage.setMinHeight(620);
        stage.setScene(scene);
        stage.setOnCloseRequest(e -> { if (currentRun != null) currentRun.cancel(); });
        stage.show();
    }

    // ------------------------------------------------------------------ helpers

    private VBox page(String heading, String hint, Node... nodes) {
        Label h = new Label(heading);
        h.setStyle(LIGHT + "-fx-font-size:20px;-fx-font-weight:bold;");
        Label l = new Label(hint);
        l.setStyle(MUTED);
        l.setWrapText(true);
        l.setMinHeight(Region.USE_PREF_SIZE);
        VBox box = new VBox(12, h, l);
        box.getChildren().addAll(nodes);
        box.setPadding(new Insets(22));
        box.setStyle("-fx-background-color:white;-fx-background-radius:14;-fx-border-color:#e4eaf2;-fx-border-radius:14;");
        return box;
    }

    private TextArea area(String prompt, int rows) {
        TextArea a = new TextArea();
        a.setPromptText(prompt);
        a.setPrefRowCount(rows);
        a.setWrapText(true);
        return a;
    }

    private Button button(String text, Runnable r) {
        Button b = new Button(text);
        b.setOnAction(e -> r.run());
        b.setMinWidth(Region.USE_PREF_SIZE);
        return b;
    }

    /** A button that always shows its full text, even when the window is narrow. */
    private Button fixed(Button b) {
        b.setMinWidth(Region.USE_PREF_SIZE);
        return b;
    }

    private Label label(String text) {
        Label l = new Label(text);
        l.setStyle(LIGHT);
        return l;
    }

    private Spinner<Integer> spinner(int min, int max, int initial, int step) {
        Spinner<Integer> s = new Spinner<>(min, max, initial, step);
        s.setEditable(true);
        s.setPrefWidth(95);
        s.focusedProperty().addListener((o, was, focused) -> { if (!focused) s.increment(0); }); // commit typed text
        return s;
    }

    private <T> TableColumn<T, String> column(String name, double width, Function<T, String> f) {
        TableColumn<T, String> c = new TableColumn<>(name);
        c.setCellValueFactory(v -> new ReadOnlyStringWrapper(f.apply(v.getValue())));
        c.setPrefWidth(width);
        return c;
    }

    private void show(String s) { new Alert(Alert.AlertType.INFORMATION, s, ButtonType.OK).showAndWait(); }

    private interface ScanCall { ScanResult call(String text) throws Exception; }

    private String format(ScanResult r) {
        return "Type: " + r.type() + "\nRisk score: " + r.score() + "/100\nClassification: " + r.classification()
                + "\nInput: " + r.input() + "\nFindings: " + r.summary()
                + (r.sha256() == null ? "" : "\nSHA-256: " + r.sha256()) + "\nTime: " + r.scannedAt();
    }

    // ------------------------------------------------------------------ single scans (URL / message / file)

    private VBox singleScanTab(String heading, String hint, String prompt, String buttonText, ScanCall call) {
        TextArea input = area(prompt, 7), out = area("Result appears here", 9);
        out.setEditable(false);
        Button scan = fixed(new Button(buttonText)), cancel = fixed(new Button("Cancel"));
        ProgressBar bar = new ProgressBar(0);
        bar.setVisible(false);
        scan.setOnAction(e -> {
            if (input.getText().isBlank()) { show("Enter some text first."); return; }
            String text = input.getText();
            runSingle(() -> call.call(text), out, scan, cancel, bar);
        });
        cancel.setDisable(true);
        return page(heading, hint, input, new HBox(10, scan, cancel, bar), out);
    }

    private VBox fileTab() {
        TextArea out = area("File analysis result appears here", 9);
        out.setEditable(false);
        Label chosen = new Label("No file selected");
        chosen.setStyle(MUTED);
        Path[] path = {null};
        Button browse = button("Choose file", () -> {
            java.io.File f = new FileChooser().showOpenDialog(primaryStage);
            if (f != null) { path[0] = f.toPath(); chosen.setText(f.getAbsolutePath()); }
        });
        Button scan = fixed(new Button("Analyze file")), cancel = fixed(new Button("Cancel"));
        ProgressBar bar = new ProgressBar(0);
        bar.setVisible(false);
        cancel.setDisable(true);
        scan.setOnAction(e -> {
            if (path[0] == null) { show("Choose a file first."); return; }
            Path p = path[0];
            runSingle(() -> analyzer.scanFile(p), out, scan, cancel, bar);
        });
        return page("File inspection", "Inspect file type, executable signatures, SHA-256 and risk indicators.",
                new HBox(10, browse, chosen), new HBox(10, scan, cancel, bar), out);
    }

    private interface Work { ScanResult run() throws Exception; }

    /** Runs one scan in the background. The UI stays responsive and the scan can be cancelled. */
    private void runSingle(Work work, TextArea out, Button scan, Button cancel, ProgressBar bar) {
        Task<ScanResult> task = new Task<>() {
            @Override protected ScanResult call() throws Exception {
                ScanResult r = work.run();
                if (!isCancelled()) history.add(r);
                return r;
            }
        };
        Runnable idle = () -> {
            scan.setDisable(false);
            cancel.setDisable(true);
            bar.setVisible(false);
            footerBar.setProgress(0);
        };
        scan.setDisable(true);
        cancel.setDisable(false);
        bar.setVisible(true);
        bar.setProgress(ProgressBar.INDETERMINATE_PROGRESS);
        footerBar.setProgress(ProgressBar.INDETERMINATE_PROGRESS);
        status.setText("Scanning…");
        out.clear();
        cancel.setOnAction(e -> { task.cancel(true); status.setText("Cancelling…"); });
        task.setOnSucceeded(e -> { out.setText(format(task.getValue())); status.setText("Scan completed"); idle.run(); });
        task.setOnFailed(e -> { out.setText("Error: " + task.getException().getMessage()); status.setText("Scan failed"); idle.run(); });
        task.setOnCancelled(e -> { out.setText("Scan cancelled."); status.setText("Scan cancelled"); idle.run(); });
        Thread t = new Thread(task, "scan-task");
        t.setDaemon(true);
        t.start();
    }

    // ------------------------------------------------------------------ batch scanner (Sprint 2 core)

    private VBox batchTab() {
        TextArea input = area("Paste one item per line: URLs and/or messages…", 6);
        ComboBox<String> mode = new ComboBox<>(FXCollections.observableArrayList("Auto-detect", "URLs only", "Messages only"));
        mode.getSelectionModel().selectFirst();
        Spinner<Integer> core = spinner(1, 64, Math.min(64, Math.max(2, Runtime.getRuntime().availableProcessors())), 1);
        Spinner<Integer> max = spinner(1, 64, Math.min(64, Math.max(4, Runtime.getRuntime().availableProcessors() * 2)), 1);
        Spinner<Integer> queue = spinner(0, 100_000, 0, 10);
        Spinner<Integer> latency = spinner(0, 2000, 100, 50);
        core.setTooltip(new Tooltip("Threads that are always kept alive and scan items in parallel."));
        max.setTooltip(new Tooltip("Upper limit of threads. Only used when the queue size is greater than 0 (extra threads start when the queue is full)."));
        queue.setTooltip(new Tooltip("How many items may wait. 0 = unbounded queue, then Max threads is ignored (pool size = Core threads)."));
        latency.setTooltip(new Tooltip("Simulated delay per item (network / reputation lookup). Makes the parallel speed-up and cancellation visible."));
        Button start = fixed(new Button("Start batch")), cancel = fixed(new Button("Cancel")), clear = fixed(new Button("Clear"));
        Button importCsv = fixed(new Button("Import CSV"));
        @SuppressWarnings("unchecked") List<BatchInput>[] importedCsv = new List[]{null};
        Label csvInfo = new Label("No CSV loaded");
        csvInfo.setStyle(MUTED);
        input.textProperty().addListener((obs, oldText, newText) -> { if (!oldText.equals(newText)) { importedCsv[0] = null; csvInfo.setText("Manual input"); } });
        importCsv.setOnAction(e -> {
            FileChooser chooser = new FileChooser();
            chooser.setTitle("Select batch CSV file");
            chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("CSV files", "*.csv"));
            java.io.File selected = chooser.showOpenDialog(primaryStage);
            if (selected == null) return;
            try {
                List<BatchInput> loaded = new CsvInputService().read(selected.toPath());
                input.setText(loaded.stream().map(BatchInput::text).collect(java.util.stream.Collectors.joining("\n")));
                importedCsv[0] = loaded;
                csvInfo.setText(selected.getName() + " · " + loaded.size() + " records loaded");
            } catch (Exception ex) {
                importedCsv[0] = null;
                show("Could not import CSV: " + ex.getMessage());
            }
        });
        cancel.setDisable(true);
        mode.setMinWidth(Region.USE_PREF_SIZE);

        TableView<BatchRow> table = new TableView<>();
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        table.setPlaceholder(new Label("No batch yet"));
        table.getColumns().add(column("#", 50, (BatchRow r) -> String.valueOf(r.index() + 1)));
        table.getColumns().add(column("Type", 90, BatchRow::type));
        table.getColumns().add(column("Input", 330, BatchRow::text));
        table.getColumns().add(statusColumn());
        table.getColumns().add(progressColumn());
        TableColumn<BatchRow, String> sc = new TableColumn<>("Score");
        sc.setCellValueFactory(v -> v.getValue().scoreProperty());
        sc.setPrefWidth(75);
        TableColumn<BatchRow, String> cc = new TableColumn<>("Classification");
        cc.setCellValueFactory(v -> v.getValue().classificationProperty());
        cc.setPrefWidth(140);
        table.getColumns().add(sc);
        table.getColumns().add(cc);
        VBox.setVgrow(table, Priority.ALWAYS);

        Label summary = new Label("Idle");
        summary.setStyle(LIGHT);
        summary.setWrapText(true);
        ProgressBar overall = new ProgressBar(0);
        overall.setPrefWidth(300);
        overall.setMinWidth(Region.USE_PREF_SIZE);

        HBox pool = new HBox(8, label("Core threads"), core, label("Max threads*"), max, label("Queue (0 = unbounded)"), queue,
                label("Simulated latency (ms)"), latency);
        pool.setAlignment(Pos.CENTER_LEFT);
        Label poolHint = new Label("* Max threads is only used when Queue > 0. Hover a field for details.");
        poolHint.setStyle(MUTED);
        HBox actions = new HBox(10, label("Input:"), mode, importCsv, start, cancel, clear, csvInfo);
        actions.setAlignment(Pos.CENTER_LEFT);
        HBox progressRow = new HBox(12, label("Overall:"), overall, summary);
        progressRow.setAlignment(Pos.CENTER_LEFT);

        start.setOnAction(e -> {
            List<BatchInput> items = importedCsv[0] != null ? importedCsv[0] : parseBatch(input.getText(), mode.getValue());
            if (items.isEmpty()) { show("Enter at least one item."); return; }
            if (items.size() > MAX_BATCH_ITEMS) { show("At most " + MAX_BATCH_ITEMS + " items per batch (you entered " + items.size() + ")."); return; }

            PoolConfig cfg = new PoolConfig(core.getValue(), max.getValue(), queue.getValue(), latency.getValue()).normalized();
            List<BatchRow> rows = new ArrayList<>();
            for (int i = 0; i < items.size(); i++) rows.add(new BatchRow(i, items.get(i)));
            table.getItems().setAll(rows);
            overall.setProgress(0);
            summary.setText("0 / " + rows.size());
            start.setDisable(true);          // one batch at a time: Cancel always refers to THIS batch
            cancel.setDisable(false);
            clear.setDisable(true);
            status.setText("Batch running (" + cfg.describe() + ")");

            BatchScanService.BatchRun run = batchService.start(items, cfg, new BatchListener() {
                @Override public void onItemChanged(int index, ItemStatus s, ScanResult r, String error) {
                    Platform.runLater(() -> rows.get(index).update(s, r, error));
                }
                @Override public void onProgress(int finished, int total) {
                    Platform.runLater(() -> {
                        overall.setProgress((double) finished / total);
                        footerBar.setProgress((double) finished / total);
                        summary.setText(finished + " / " + total);
                    });
                }
            });
            currentRun = run;
            run.completion().thenAccept(rep -> Platform.runLater(() -> {
                summary.setText(rep.processed() + " / " + rep.total() + " · done " + rep.done() + " (safe " + rep.safe()
                        + ", elevated " + rep.elevated() + ") · failed " + rep.failed() + " · cancelled " + rep.cancelled()
                        + " · " + rep.elapsedMs() + " ms");
                status.setText(rep.cancelRequested() ? "Batch cancelled" : "Batch completed");
                start.setDisable(false);
                cancel.setDisable(true);
                clear.setDisable(false);
                footerBar.setProgress(0);
                currentRun = null;
            }));
        });
        cancel.setOnAction(e -> {
            if (currentRun != null) {
                currentRun.cancel(); // non-blocking: returns immediately, rows turn to CANCELLED as workers stop
                cancel.setDisable(true);
                status.setText("Cancelling…");
            }
        });
        clear.setOnAction(e -> { table.getItems().clear(); input.clear(); importedCsv[0] = null; csvInfo.setText("No CSV loaded"); summary.setText("Idle"); overall.setProgress(0); });

        return page("Concurrent batch scanner",
                "URLs and messages are scanned at the same time by a ThreadPoolExecutor. Each line has its own live status and progress bar. "
                        + "Latency simulates a network/reputation lookup so you can see the pool working and cancel it.",
                input, actions, pool, poolHint, progressRow, table);
    }

    private List<BatchInput> parseBatch(String raw, String mode) {
        List<BatchInput> items = new ArrayList<>();
        for (String line : raw.split("\\R")) {
            String t = line.trim();
            if (t.isEmpty()) continue;
            items.add(switch (mode) {
                case "URLs only" -> new BatchInput(BatchInput.Kind.URL, t);
                case "Messages only" -> new BatchInput(BatchInput.Kind.MESSAGE, t);
                default -> BatchInput.auto(t);
            });
        }
        return items;
    }

    private TableColumn<BatchRow, ItemStatus> statusColumn() {
        TableColumn<BatchRow, ItemStatus> c = new TableColumn<>("Status");
        c.setCellValueFactory(v -> v.getValue().statusProperty());
        c.setPrefWidth(100);
        c.setCellFactory(col -> new TableCell<>() {
            @Override protected void updateItem(ItemStatus s, boolean empty) {
                super.updateItem(s, empty);
                if (empty || s == null) { setText(null); setStyle(""); return; }
                setText(s.name());
                String color = switch (s) {
                    case QUEUED -> "#6b7280";
                    case RUNNING -> "#1d4ed8";
                    case DONE -> "#15803d";
                    case FAILED -> "#b91c1c";
                    case CANCELLED -> "#b45309";
                };
                setStyle("-fx-text-fill:" + color + ";-fx-font-weight:bold;");
            }
        });
        return c;
    }

    private TableColumn<BatchRow, Number> progressColumn() {
        TableColumn<BatchRow, Number> c = new TableColumn<>("Progress");
        c.setCellValueFactory(v -> v.getValue().progressProperty());
        c.setPrefWidth(120);
        c.setCellFactory(col -> new TableCell<>() {
            private final ProgressBar bar = new ProgressBar(0);
            { bar.setMaxWidth(Double.MAX_VALUE); }
            @Override protected void updateItem(Number v, boolean empty) {
                super.updateItem(v, empty);
                if (empty || v == null) { setGraphic(null); return; }
                bar.setProgress(v.doubleValue());
                setGraphic(bar);
            }
        });
        return c;
    }

    // ------------------------------------------------------------------ history

    private Node historyTab(java.util.function.Consumer<Runnable> exposeRefresh) {
        TableView<ScanResult> t = new TableView<>();
        t.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        t.getColumns().add(column("Time", 190, (ScanResult r) -> r.scannedAt().toString()));
        t.getColumns().add(column("Type", 80, ScanResult::type));
        t.getColumns().add(column("Input", 380, (ScanResult r) -> r.input().replace('\n', ' ')));
        t.getColumns().add(column("Score", 70, (ScanResult r) -> String.valueOf(r.score())));
        t.getColumns().add(column("Classification", 140, ScanResult::classification));
        VBox.setVgrow(t, Priority.ALWAYS);
        Label count = new Label();
        count.setStyle(LIGHT);
        Runnable refresh = () -> { t.getItems().setAll(history.all()); count.setText(t.getItems().size() + " records"); };
        exposeRefresh.accept(refresh);
        Button clear = button("Clear history", () -> {
            Alert a = new Alert(Alert.AlertType.CONFIRMATION, "Delete all saved scan history?", ButtonType.OK, ButtonType.CANCEL);
            if (a.showAndWait().orElse(ButtonType.CANCEL) == ButtonType.OK) { history.clear(); refresh.run(); }
        });
        refresh.run();
        return page("Scan history", "Locally stored scan results (thread-safe, shared by every scanner and worker).",
                new HBox(10, button("Refresh", refresh), clear, count), t);
    }

    // ------------------------------------------------------------------ performance lab

    private VBox performanceTab() {
        Spinner<Integer> records = spinner(50, 10_000, 400, 50);
        Spinner<Integer> latency = spinner(0, 50, 2, 1);
        Spinner<Integer> repeats = spinner(1, 9, 3, 1);
        TextField workers = new TextField("1,2,4,8,16");
        workers.setPrefWidth(150);
        Button run = fixed(new Button("Run benchmark")), cancel = fixed(new Button("Cancel"));
        cancel.setDisable(true);
        ProgressBar bar = new ProgressBar(0);
        bar.setPrefWidth(220);
        Label info = new Label("This machine: " + Runtime.getRuntime().availableProcessors() + " logical cores");
        info.setStyle(MUTED);

        TableView<BenchmarkService.Row> table = new TableView<>();
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        table.setPlaceholder(new Label("Run the benchmark to see results"));
        table.getColumns().add(column("Pool size", 90, (BenchmarkService.Row r) -> String.valueOf(r.workers())));
        table.getColumns().add(column("Sequential (ms)", 130, (BenchmarkService.Row r) -> String.format("%.1f", r.sequentialMs())));
        table.getColumns().add(column("Parallel (ms)", 130, (BenchmarkService.Row r) -> String.format("%.1f", r.parallelMs())));
        table.getColumns().add(column("Speed-up", 100, (BenchmarkService.Row r) -> String.format("%.2fx", r.speedup())));
        table.getColumns().add(column("Flagged seq / par", 140, (BenchmarkService.Row r) -> r.sequentialFlagged() + " / " + r.parallelFlagged()));
        table.getColumns().add(column("Same result?", 100, (BenchmarkService.Row r) -> r.consistent() ? "yes" : "NO — BUG"));
        VBox.setVgrow(table, Priority.ALWAYS);
        Label note = new Label();
        note.setStyle(LIGHT);

        run.setOnAction(e -> {
            int[] counts;
            try {
                counts = Arrays.stream(workers.getText().split(",")).map(String::trim).filter(s -> !s.isEmpty()).mapToInt(Integer::parseInt).toArray();
                if (counts.length == 0) throw new NumberFormatException();
            } catch (NumberFormatException ex) { show("Pool sizes must be numbers separated by commas, e.g. 1,2,4,8"); return; }
            int n = records.getValue(), lat = latency.getValue(), reps = repeats.getValue();
            Task<BenchmarkService.Report> task = new Task<>() {
                @Override protected BenchmarkService.Report call() throws Exception {
                    return new BenchmarkService().sweep(n, lat, counts, reps, (s, total) -> updateProgress(s, total), this::isCancelled);
                }
            };
            run.setDisable(true);
            cancel.setDisable(false);
            table.getItems().clear();
            note.setText("");
            bar.progressProperty().bind(task.progressProperty());
            status.setText("Benchmark running…");
            Runnable idle = () -> { bar.progressProperty().unbind(); run.setDisable(false); cancel.setDisable(true); };
            cancel.setOnAction(ev -> { task.cancel(true); status.setText("Cancelling…"); });
            task.setOnSucceeded(ev -> {
                var rep = task.getValue();
                table.getItems().setAll(rep.rows());
                note.setText(rep.records() + " records · latency " + rep.latencyMs() + " ms/item · median of " + rep.repeats() + " runs. "
                        + (rep.latencyMs() == 0 ? "With 0 ms latency the work is pure CPU and very short, so thread overhead can cancel the gain."
                        : "With latency the work is I/O-like, so more threads help until the pool is larger than the number of items in flight."));
                status.setText("Benchmark completed");
                idle.run();
                bar.setProgress(1);
            });
            task.setOnFailed(ev -> { note.setText("Error: " + task.getException()); status.setText("Benchmark failed"); idle.run(); });
            task.setOnCancelled(ev -> { note.setText("Benchmark cancelled."); status.setText("Benchmark cancelled"); idle.run(); bar.setProgress(0); });
            Thread t = new Thread(task, "benchmark-task");
            t.setDaemon(true);
            t.start();
        });

        HBox params = new HBox(8, label("Records"), records, label("Latency (ms)"), latency, label("Repeats"), repeats, label("Pool sizes"), workers);
        params.setAlignment(Pos.CENTER_LEFT);
        HBox actions = new HBox(10, run, cancel, bar);
        actions.setAlignment(Pos.CENTER_LEFT);
        return page("Performance lab",
                "Compares sequential scanning with a thread pool for several pool sizes (warm-up first, median of several runs).",
                params, actions, info, table, note);
    }

    public static void main(String[] args) { launch(args); }
}
