package io.github.chains_project.theo.static_analysis.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.chains_project.theo.static_analysis.model.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Path;
import java.util.*;
import java.util.stream.Collectors;

public class JsonReportWriter {

    private static final Logger log = LoggerFactory.getLogger(JsonReportWriter.class);
    private static final ObjectMapper mapper = new ObjectMapper();

    public void writeChangesJson(AnalysisSummary summary, ChangeSet changeSet,
                                 Path reportDir, boolean reachableOnly,
                                 AnalysisSummary previousSummary) throws IOException {
        if (changeSet == null || !changeSet.hasPreviousRun()) return;

        Map<String, Object> root = new LinkedHashMap<>();
        root.put("hasPreviousRun", true);
        root.put("hasChanges", changeSet.hasChanges());

        List<Map<String, Object>> modifiedList = new ArrayList<>();
        for (ChangeSet.DependencyChange mod : changeSet.getModifiedDependencies()) {
            Map<String, Object> depChange = new LinkedHashMap<>();
            depChange.put("groupId", mod.groupId());
            depChange.put("artifactId", mod.artifactId());
            depChange.put("oldVersion", mod.oldVersion());
            depChange.put("newVersion", mod.newVersion());

            List<Map<String, Object>> added = buildApiEntries(
                    mod.addedApis(), "ADDED", mod, summary, reachableOnly);
            List<Map<String, Object>> removed = buildApiEntries(
                    mod.removedApis(), "REMOVED", mod, summary, reachableOnly);

            Map<String, AttributedChange> attrByApi = new HashMap<>();
            if (mod.attributions() != null) {
                for (AttributedChange attr : mod.attributions()) {
                    attrByApi.putIfAbsent(attr.entry().sensitiveApi(), attr);
                }
            }

            for (Map<String, Object> entry : added) {
                AttributedChange attr = attrByApi.get(entry.get("sensitiveApi"));
                if (attr != null) {
                    entry.put("rootCause", attr.rootCause().name());
                    entry.put("rootCauseLabel", attr.rootCause().label());
                    entry.put("explanation", attr.explanation());
                    if (attr.changedDeps() != null && !attr.changedDeps().isEmpty()) {
                        entry.put("changedDeps", attr.changedDeps().stream()
                                .map(cd -> {
                                    Map<String, Object> m = new LinkedHashMap<>();
                                    m.put("depGa", cd.depGa());
                                    m.put("pathPosition", cd.pathPosition());
                                    m.put("oldVersion", cd.oldVersion());
                                    m.put("newVersion", cd.newVersion());
                                    return m;
                                }).toList());
                    }
                    if (attr.packageMapConflictNote() != null) {
                        entry.put("packageMapConflictNote", attr.packageMapConflictNote());
                    }
                }
            }

            depChange.put("addedApis", added);
            depChange.put("removedApis", removed);
            modifiedList.add(depChange);
        }
        root.put("modified", modifiedList);

        List<Map<String, Object>> addedDeps = new ArrayList<>();
        for (DependencyReport dep : changeSet.getAddedDependencies()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("groupId", dep.getGroupId());
            m.put("artifactId", dep.getArtifactId());
            m.put("version", dep.getVersion());
            m.put("apiCount", dep.sensitiveApiCount());
            addedDeps.add(m);
        }
        root.put("addedDependencies", addedDeps);

        List<Map<String, Object>> removedDeps = new ArrayList<>();
        for (DependencyReport dep : changeSet.getRemovedDependencies()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("groupId", dep.getGroupId());
            m.put("artifactId", dep.getArtifactId());
            m.put("version", dep.getVersion());
            removedDeps.add(m);
        }
        root.put("removedDependencies", removedDeps);

        Map<String, Integer> attrCounts = new LinkedHashMap<>();
        for (RootCause rc : RootCause.values()) {
            attrCounts.put(rc.name(), 0);
        }
        int totalCallDepth = 0;
        int callDepthCount = 0;
        int maxCallDepth = 0;
        int minCallDepth = Integer.MAX_VALUE;
        for (ChangeSet.DependencyChange mod : changeSet.getModifiedDependencies()) {
            if (mod.attributions() == null) continue;
            for (AttributedChange attr : mod.attributions()) {
                if (attr.rootCause() != null) {
                    attrCounts.merge(attr.rootCause().name(), 1, Integer::sum);
                }
                int depth = attr.entry().callDepth();
                if (depth > 0) {
                    totalCallDepth += depth;
                    callDepthCount++;
                    maxCallDepth = Math.max(maxCallDepth, depth);
                    minCallDepth = Math.min(minCallDepth, depth);
                }
            }
        }
        root.put("attribution", attrCounts);
        if (callDepthCount > 0) {
            Map<String, Object> depthStats = new LinkedHashMap<>();
            depthStats.put("min", minCallDepth);
            depthStats.put("max", maxCallDepth);
            depthStats.put("avg", Math.round((double) totalCallDepth / callDepthCount * 100.0) / 100.0);
            depthStats.put("count", callDepthCount);
            root.put("callDepth", depthStats);
        }

        Path outFile = reportDir.resolve("changes.json");
        mapper.writerWithDefaultPrettyPrinter().writeValue(outFile.toFile(), root);
        log.info("Wrote {}", outFile);
    }

    private List<Map<String, Object>> buildApiEntries(List<SensitiveApiEntry> apis,
                                                       String direction,
                                                       ChangeSet.DependencyChange mod,
                                                       AnalysisSummary summary,
                                                       boolean reachableOnly) {
        List<Map<String, Object>> result = new ArrayList<>();
        for (SensitiveApiEntry entry : apis) {
            if (reachableOnly && "ADDED".equals(direction)
                    && !summary.isReachable(mod.gav(), entry.sensitiveApi())) {
                continue;
            }
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("sensitiveApi", entry.sensitiveApi());
            m.put("direction", direction);
            m.put("accessType", entry.accessType());
            m.put("category", entry.category());
            m.put("subcategory", entry.subcategory());
            if (entry.callDepth() > 0) {
                m.put("callDepth", entry.callDepth());
            }
            if (entry.pathDependencyGas() != null && !entry.pathDependencyGas().isEmpty()) {
                m.put("pathDependencyGas", entry.pathDependencyGas());
            }
            result.add(m);
        }
        return result;
    }
}
