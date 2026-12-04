package io.github.chains_project.theo.static_analysis.model;

/**
 * Records a dependency along a call path whose version changed between runs.
 */
public record ChangedDependency(
        String depGa,
        int pathPosition,
        String oldVersion,
        String newVersion
) {
}
