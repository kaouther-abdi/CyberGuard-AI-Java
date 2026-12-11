package com.cyberguard.ai.app;

import com.cyberguard.ai.model.BatchInput;
import com.cyberguard.ai.model.ItemStatus;
import com.cyberguard.ai.model.ScanResult;
import javafx.beans.property.*;

/** One row of the batch table. Only touched from the JavaFX thread. */
public class BatchRow {
    private final int index;
    private final BatchInput input;
    private final ObjectProperty<ItemStatus> status = new SimpleObjectProperty<>(ItemStatus.QUEUED);
    private final DoubleProperty progress = new SimpleDoubleProperty(0);
    private final StringProperty score = new SimpleStringProperty("");
    private final StringProperty classification = new SimpleStringProperty("");

    public BatchRow(int index, BatchInput input) { this.index = index; this.input = input; }

    public void update(ItemStatus s, ScanResult r, String error) {
        status.set(s);
        progress.set(switch (s) {
            case QUEUED -> 0;
            case RUNNING -> INDETERMINATE;
            default -> 1;
        });
        if (r != null) { score.set(r.score() + "/100"); classification.set(r.classification()); }
        if (s == ItemStatus.FAILED) classification.set("ERROR: " + error);
        if (s == ItemStatus.CANCELLED) classification.set("—");
    }

    private static final double INDETERMINATE = -1.0; // same value as javafx.scene.control.ProgressBar.INDETERMINATE_PROGRESS

    public int index() { return index; }
    public String type() { return input.kind().name(); }
    public String text() { return input.text().replace('\n', ' '); }
    public ObjectProperty<ItemStatus> statusProperty() { return status; }
    public DoubleProperty progressProperty() { return progress; }
    public StringProperty scoreProperty() { return score; }
    public StringProperty classificationProperty() { return classification; }
}
