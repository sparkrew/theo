package io.github.chains_project.theo.static_analysis.model;

import java.util.List;

/**
 * A sensitive API change paired with its root-cause attribution.
 * Wraps a {@link SensitiveApiEntry} with the reason the change occurred.
 */
public record AttributedChange(
        SensitiveApiEntry entry,
        String changeDirection,
        RootCause rootCause,
        String depGa,
        String explanation,
        List<ChangedDependency> changedDeps,
        String packageMapConflictNote
) {
    public AttributedChange(SensitiveApiEntry entry, String changeDirection,
                            RootCause rootCause, String depGa, String explanation) {
        this(entry, changeDirection, rootCause, depGa, explanation, List.of(), null);
    }

    public AttributedChange(SensitiveApiEntry entry, String changeDirection,
                            RootCause rootCause, String depGa, String explanation,
                            List<ChangedDependency> changedDeps) {
        this(entry, changeDirection, rootCause, depGa, explanation, changedDeps, null);
    }
}

