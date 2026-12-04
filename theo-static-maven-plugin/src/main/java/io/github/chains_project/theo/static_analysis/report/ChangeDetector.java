package io.github.chains_project.theo.static_analysis.report;

import io.github.chains_project.theo.static_analysis.model.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.*;
import java.util.stream.Collectors;

public class ChangeDetector {

    private static final Logger log = LoggerFactory.getLogger(ChangeDetector.class);

    public ChangeSet detectChanges(AnalysisSummary previous, AnalysisSummary current) {
        return detectChangesWithAttribution(previous, current);
    }

    private ChangeSet detectChangesWithAttribution(AnalysisSummary previous, AnalysisSummary current) {
        if (previous == null) {
            log.info("No previous run found; treating all {} dependencies as newly added",
                    current.getDependencyReports().size());
            return new ChangeSet(
                    current.getDependencyReports(),
                    Collections.emptyList(),
                    Collections.emptyList(),
                    false
            );
        }

        Map<String, DependencyReport> previousByGa = indexByGroupArtifact(previous.getDependencyReports());
        Map<String, DependencyReport> currentByGa = indexByGroupArtifact(current.getDependencyReports());

        Set<String> prevBoundaryKeys = buildBoundaryLookup(previous);
        Set<String> currBoundaryKeys = buildBoundaryLookup(current);
        Map<String, String> prevVersions = getVersionMap(previous);
        Map<String, String> currVersions = getVersionMap(current);

        List<DependencyReport> added = new ArrayList<>();
        List<DependencyReport> removed = new ArrayList<>();
        List<ChangeSet.DependencyChange> modified = new ArrayList<>();

        for (Map.Entry<String, DependencyReport> entry : currentByGa.entrySet()) {
            String ga = entry.getKey();
            DependencyReport currentReport = entry.getValue();
            DependencyReport previousReport = previousByGa.get(ga);

            if (previousReport == null) {
                added.add(currentReport);
            } else {
                ChangeSet.DependencyChange change = compareApis(previousReport, currentReport,
                        prevBoundaryKeys, currBoundaryKeys, prevVersions, currVersions);
                if (change != null) {
                    modified.add(change);
                }
            }
        }

        for (String ga : previousByGa.keySet()) {
            if (!currentByGa.containsKey(ga)) {
                removed.add(previousByGa.get(ga));
            }
        }

        log.info("Change detection complete: {} added, {} removed, {} modified",
                added.size(), removed.size(), modified.size());

        return new ChangeSet(added, removed, modified, true);
    }

    private Map<String, DependencyReport> indexByGroupArtifact(List<DependencyReport> reports) {
        Map<String, DependencyReport> index = new LinkedHashMap<>();
        if (reports == null) return index;
        for (DependencyReport report : reports) {
            String ga = report.getGroupId() + ":" + report.getArtifactId();
            if (index.containsKey(ga)) {
                log.warn("Duplicate GA key {} in analysis results -- keeping the later entry", ga);
            }
            index.put(ga, report);
        }
        return index;
    }

    private ChangeSet.DependencyChange compareApis(DependencyReport previousReport,
                                                    DependencyReport currentReport,
                                                    Set<String> prevBoundaryKeys,
                                                    Set<String> currBoundaryKeys,
                                                    Map<String, String> prevVersions,
                                                    Map<String, String> currVersions) {
        Set<String> previousApis = extractSensitiveApiNames(previousReport);
        Set<String> currentApis = extractSensitiveApiNames(currentReport);

        Set<String> addedNames = new LinkedHashSet<>(currentApis);
        addedNames.removeAll(previousApis);

        Set<String> removedNames = new LinkedHashSet<>(previousApis);
        removedNames.removeAll(currentApis);

        if (addedNames.isEmpty() && removedNames.isEmpty()) {
            return null;
        }

        List<SensitiveApiEntry> addedEntries = filterEntriesByNames(currentReport.getSensitiveApis(), addedNames);
        List<SensitiveApiEntry> removedEntries = filterEntriesByNames(previousReport.getSensitiveApis(), removedNames);

        log.debug("Dependency {}:{} changed: {} APIs added, {} removed",
                currentReport.getGroupId(), currentReport.getArtifactId(),
                addedEntries.size(), removedEntries.size());

        List<AttributedChange> attributions = attributeChanges(
                addedEntries, removedEntries, previousReport, currentReport,
                prevBoundaryKeys, currBoundaryKeys, prevVersions, currVersions);

        return new ChangeSet.DependencyChange(
                currentReport.getGroupId(),
                currentReport.getArtifactId(),
                previousReport.getVersion(),
                currentReport.getVersion(),
                addedEntries,
                removedEntries,
                attributions
        );
    }

    private List<AttributedChange> attributeChanges(
            List<SensitiveApiEntry> addedEntries,
            List<SensitiveApiEntry> removedEntries,
            DependencyReport previousReport,
            DependencyReport currentReport,
            Set<String> prevBoundaryKeys,
            Set<String> currBoundaryKeys,
            Map<String, String> prevVersions,
            Map<String, String> currVersions) {

        List<AttributedChange> attributions = new ArrayList<>();
        String depGa = currentReport.getGroupId() + ":" + currentReport.getArtifactId();
        boolean depVersionChanged = !previousReport.getVersion().equals(currentReport.getVersion());

        for (SensitiveApiEntry entry : addedEntries) {
            ClassificationResult result = classifyChange(entry, depGa, depVersionChanged,
                    prevBoundaryKeys, prevVersions, currVersions);
            attributions.add(new AttributedChange(entry, "ADDED", result.rootCause, depGa,
                    describeAttribution(result.rootCause, depGa, result.changedDeps),
                    result.changedDeps, result.packageMapConflictNote));
        }

        for (SensitiveApiEntry entry : removedEntries) {
            ClassificationResult result = classifyChange(entry, depGa, depVersionChanged,
                    currBoundaryKeys, prevVersions, currVersions);
            attributions.add(new AttributedChange(entry, "REMOVED", result.rootCause, depGa,
                    describeAttribution(result.rootCause, depGa, result.changedDeps),
                    result.changedDeps, result.packageMapConflictNote));
        }

        return attributions;
    }

    private record ClassificationResult(RootCause rootCause, List<ChangedDependency> changedDeps,
                                         String packageMapConflictNote) {
        ClassificationResult(RootCause rootCause, List<ChangedDependency> changedDeps) {
            this(rootCause, changedDeps, null);
        }
    }

    private ClassificationResult classifyChange(SensitiveApiEntry entry, String depGa,
                                                 boolean depVersionChanged, Set<String> boundaryKeys,
                                                 Map<String, String> prevVersions,
                                                 Map<String, String> currVersions) {
        String boundaryKey = extractBoundaryKey(entry, depGa);
        boolean boundaryExisted = boundaryKey != null && boundaryKeys.contains(boundaryKey);
        boolean isIndirect = "INDIRECT".equals(entry.accessType());

        if (boundaryExisted) {
            if (depVersionChanged) {
                return new ClassificationResult(
                        isIndirect ? RootCause.DEP_INITIATED_INDIRECT : RootCause.DEP_INITIATED,
                        List.of());
            }
            if (isIndirect) {
                List<ChangedDependency> changedDeps = findChangedPathDeps(
                        entry, depGa, prevVersions, currVersions);
                if (!changedDeps.isEmpty()) {
                    return new ClassificationResult(RootCause.INDIRECT_DEP_INITIATED, changedDeps);
                }
                ClassificationResult conflictResult = checkPackageMapConflicts(
                        entry, depGa, prevVersions, currVersions);
                if (conflictResult != null) {
                    return conflictResult;
                }
            }
            return new ClassificationResult(RootCause.UNKNOWN_INITIATION, List.of());
        } else {
            return new ClassificationResult(
                    isIndirect ? RootCause.CLIENT_INITIATED_INDIRECT : RootCause.CLIENT_INITIATED,
                    List.of());
        }
    }

    private ClassificationResult checkPackageMapConflicts(SensitiveApiEntry entry, String depGa,
                                                           Map<String, String> prevVersions,
                                                           Map<String, String> currVersions) {
        List<String> conflicts = entry.conflictingDepGas();
        if (conflicts == null || conflicts.isEmpty()) return null;
        for (String conflictGa : conflicts) {
            if (conflictGa.equals(depGa)) continue;
            String prevVer = prevVersions.get(conflictGa);
            String currVer = currVersions.get(conflictGa);
            if (prevVer == null && currVer == null) continue;
            if (prevVer != null && prevVer.equals(currVer)) continue;
            String note = "Package map conflict: " + conflictGa
                    + " shares a Java package with a dep on the path";
            List<ChangedDependency> cd = List.of(new ChangedDependency(
                    conflictGa, 0,
                    prevVer != null ? prevVer : "(new)",
                    currVer != null ? currVer : "(removed)"));
            return new ClassificationResult(RootCause.INDIRECT_DEP_INITIATED, cd, note);
        }
        return null;
    }

    private List<ChangedDependency> findChangedPathDeps(SensitiveApiEntry entry, String depGa,
                                                         Map<String, String> prevVersions,
                                                         Map<String, String> currVersions) {
        List<String> pathDeps = entry.pathDependencyGas();
        if (pathDeps != null && !pathDeps.isEmpty()) {
            List<ChangedDependency> changed = new ArrayList<>();
            for (int i = 0; i < pathDeps.size(); i++) {
                String ga = pathDeps.get(i);
                if (ga.equals(depGa)) continue;
                String prevVer = prevVersions.get(ga);
                String currVer = currVersions.get(ga);
                if (prevVer == null && currVer == null) continue;
                if (prevVer != null && prevVer.equals(currVer)) continue;
                changed.add(new ChangedDependency(ga, i + 1,
                        prevVer != null ? prevVer : "(new)",
                        currVer != null ? currVer : "(removed)"));
            }
            return changed;
        }
        // Fallback: project-wide check for entries without path data
        if (hasTransitiveDepVersionChange(prevVersions, currVersions, depGa)) {
            return List.of(new ChangedDependency("(unknown — no path data)", 0, "", ""));
        }
        return List.of();
    }

    /**
     * Returns the best available version map: the full map from all resolved
     * deps if available, otherwise built from dependencyReports only.
     */
    private Map<String, String> getVersionMap(AnalysisSummary summary) {
        if (summary.getAllDependencyVersions() != null && !summary.getAllDependencyVersions().isEmpty()) {
            return summary.getAllDependencyVersions();
        }
        return buildVersionMapFromReports(summary);
    }

    private Map<String, String> buildVersionMapFromReports(AnalysisSummary summary) {
        Map<String, String> versions = new HashMap<>();
        if (summary == null || summary.getDependencyReports() == null) return versions;
        for (DependencyReport dep : summary.getDependencyReports()) {
            versions.put(dep.getGroupId() + ":" + dep.getArtifactId(), dep.getVersion());
        }
        return versions;
    }

    private boolean hasTransitiveDepVersionChange(Map<String, String> prevVersions,
                                                   Map<String, String> currVersions,
                                                   String depGa) {
        for (Map.Entry<String, String> curr : currVersions.entrySet()) {
            String ga = curr.getKey();
            if (ga.equals(depGa)) continue;
            String prevVersion = prevVersions.get(ga);
            if (prevVersion != null && !prevVersion.equals(curr.getValue())) return true;
            if (prevVersion == null) return true;
        }
        for (String ga : prevVersions.keySet()) {
            if (!ga.equals(depGa) && !currVersions.containsKey(ga)) return true;
        }
        return false;
    }

    private String extractBoundaryKey(SensitiveApiEntry entry, String depGa) {
        if (entry.fullPath() == null || entry.fullPath().isEmpty()) return null;
        String clientMethod = entry.fullPath().get(0).method();
        String depMethod = entry.entryPoint();
        return clientMethod + "::" + depMethod + "::" + depGa;
    }

    private Set<String> buildBoundaryLookup(AnalysisSummary previous) {
        Set<String> keys = new HashSet<>();
        if (previous == null || previous.getBoundaryInteractions() == null) return keys;
        for (BoundaryInteraction bi : previous.getBoundaryInteractions()) {
            keys.add(bi.clientMethod() + "::" + bi.depMethod() + "::" + bi.depArtifactGa());
        }
        return keys;
    }

    private String describeAttribution(RootCause cause, String depGa, List<ChangedDependency> changedDeps) {
        String depList = changedDeps.isEmpty() ? ""
                : " [" + changedDeps.stream()
                    .map(c -> c.depGa() + " pos " + c.pathPosition()
                            + " " + c.oldVersion() + "→" + c.newVersion())
                    .collect(Collectors.joining("; ")) + "]";
        return switch (cause) {
            case CLIENT_INITIATED -> "Client boundary changed, direct access to " + depGa;
            case CLIENT_INITIATED_INDIRECT -> "Client boundary changed, indirect access via " + depGa;
            case DEP_INITIATED -> "Boundary stable, " + depGa + " version changed, direct access";
            case DEP_INITIATED_INDIRECT -> "Boundary stable, " + depGa + " version changed, indirect access";
            case INDIRECT_DEP_INITIATED -> "Boundary stable, " + depGa + " version unchanged, transitive dep changed" + depList;
            case UNKNOWN_INITIATION -> "Boundary stable, " + depGa + " version unchanged, no dep version change detected";
        };
    }

    private Set<String> extractSensitiveApiNames(DependencyReport report) {
        if (report.getSensitiveApis() == null) return Collections.emptySet();
        return report.getSensitiveApis().stream()
                .map(SensitiveApiEntry::sensitiveApi)
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }

    private List<SensitiveApiEntry> filterEntriesByNames(List<SensitiveApiEntry> entries,
                                                         Set<String> names) {
        if (entries == null || names.isEmpty()) return Collections.emptyList();
        Set<String> seen = new HashSet<>();
        return entries.stream()
                .filter(entry -> names.contains(entry.sensitiveApi()))
                .filter(entry -> seen.add(entry.sensitiveApi()))
                .collect(Collectors.toList());
    }
}
