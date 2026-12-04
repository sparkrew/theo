package io.github.chains_project.theo.static_analysis.mojo;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.chains_project.theo.static_analysis.analysis.AnalysisOrchestrator;
import io.github.chains_project.theo.theo_commons.PackageMatcher;
import io.github.chains_project.theo.static_analysis.report.ChangeDetector;
import io.github.chains_project.theo.static_analysis.analysis.ClientReachabilityAnalyzer;
import io.github.chains_project.theo.static_analysis.analysis.DependencyAnalyzer;
import io.github.chains_project.theo.static_analysis.analysis.PackageMapBuilder;
import io.github.chains_project.theo.static_analysis.cache.CacheManager;
import io.github.chains_project.theo.static_analysis.cache.SnapshotManager;
import io.github.chains_project.theo.static_analysis.model.BoundaryInteraction;
import io.github.chains_project.theo.static_analysis.model.ReachableSnapshot;
import io.github.chains_project.theo.static_analysis.model.AnalysisSummary;
import io.github.chains_project.theo.static_analysis.model.ChangeSet;
import io.github.chains_project.theo.static_analysis.model.DependencyReport;
import io.github.chains_project.theo.static_analysis.report.CliReporter;
import io.github.chains_project.theo.static_analysis.report.HtmlReportGenerator;
import io.github.chains_project.theo.static_analysis.report.JsonReportWriter;
import io.github.chains_project.theo.static_analysis.report.PomSuggestionGenerator;
import org.apache.maven.artifact.Artifact;
import org.apache.maven.plugin.AbstractMojo;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.MojoFailureException;
import org.apache.maven.plugins.annotations.LifecyclePhase;
import org.apache.maven.plugins.annotations.Mojo;
import org.apache.maven.plugins.annotations.Parameter;
import org.apache.maven.plugins.annotations.ResolutionScope;
import org.apache.maven.project.MavenProject;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Analyzes all dependencies of the current project for sensitive API usage,
 * determines which of those APIs are reachable from the client project's code,
 * and generates HTML reports. Results are cached so unchanged dependencies
 * are not re-analyzed on subsequent runs.
 */
@Mojo(
        name = "analyze",
        defaultPhase = LifecyclePhase.VERIFY,
        requiresDependencyResolution = ResolutionScope.TEST
)
public class AnalyzeMojo extends AbstractMojo {

    @Parameter(defaultValue = "${project}", required = true, readonly = true)
    private MavenProject project;

    /** Comma-separated package names of the client project (e.g. "com.example.app"). */
    @Parameter(property = "theo.packageNames", required = true)
    private String packageNames;

    /** Directory for the HTML reports. */
    @Parameter(property = "theo.reportDir", defaultValue = "${project.build.directory}/theo-report")
    protected File reportDir;

    /** Persistent cache directory. */
    @Parameter(property = "theo.cacheDir", defaultValue = "${user.home}/.theo/cache")
    private File cacheDir;

    /** Controls CLI output verbosity. When true, shows all changes; when false, only reachable changes. */
    @Parameter(property = "theo.verbose", defaultValue = "true")
    private boolean verbose;

    /** Path to the package-static-analyzer jar-with-dependencies. If not set, resolved from local repo. */
    @Parameter(property = "theo.analyzerJarPath")
    private File analyzerJarPath;

    /** Path to the package map JSON. If not set, looks in target/theo-package-map.json. */
    @Parameter(property = "theo.packageMapPath", defaultValue = "${project.build.directory}/theo-package-map.json")
    private File packageMapPath;

    /** When true, dependencies sharing the client project's groupId are skipped during analysis. */
    @Parameter(property = "theo.skipSameGroupId", defaultValue = "true")
    private boolean skipSameGroupId;

    /** When true, only direct dependencies are analyzed. When false (default), all transitive dependencies are included. */
    @Parameter(property = "theo.directOnly", defaultValue = "false")
    private boolean directOnly;

    /** When true, only the reachable report is generated. */
    @Parameter(property = "theo.reachableOnly", defaultValue = "false")
    private boolean reachableOnly;

    /** History folder for snapshots. */
    @Parameter(property = "theo.historyDir", defaultValue = "${user.home}/.theo/history")
    private File historyDir;

    /** Compare against the Nth most recent snapshot instead of last-run. 0 = use last-run (default). */
    @Parameter(property = "theo.compareWith", defaultValue = "0")
    private int compareWith;

    /** When true, fail the build if reachable sensitive APIs have additions or modifications. */
    @Parameter(property = "theo.failOnChange", defaultValue = "false")
    private boolean failOnChange;

    /** When true, only show dep-initiated and indirect-dep-initiated changes in the report. */
    @Parameter(property = "theo.depChangesOnly", defaultValue = "false")
    private boolean depChangesOnly;

    /** When true, suppress API removal entries from the report. */
    @Parameter(property = "theo.hideRemovals", defaultValue = "false")
    private boolean hideRemovals;

    /** Local Maven repository path, used to resolve the analyzer jar when no explicit path is given. */
    @Parameter(defaultValue = "${settings.localRepository}", readonly = true)
    private String localRepository;

    // Stored after runAnalysis so subclasses can access the change set
    protected ChangeSet lastChangeSet;
    protected AnalysisSummary lastSummary;

    @Override
    public void execute() throws MojoExecutionException, MojoFailureException {
        AnalysisSummary summary = runAnalysis();
        if (summary == null) return;
        checkFailOnChange();
    }

    /**
     * Runs the full analysis pipeline and returns the summary. Subclasses
     * (like CveCheckMojo) call this and then layer on additional logic.
     */
    protected AnalysisSummary runAnalysis() throws MojoExecutionException {
        if ("pom".equals(project.getPackaging())) {
            getLog().info("Skipping POM module " + project.getArtifactId() + " (no compiled code to analyze)");
            return null;
        }

        // Suppress SootUp's verbose warnings about unresolved methods.
        // These are expected when analyzing incomplete classpaths and are not actionable.
        System.setProperty("org.slf4j.simpleLogger.log.sootup", "error");

        try {
            PackageMatcher.reset();
            Path mapPath = ensurePackageMap();
            Map<String, Set<String>> packageMap = loadPackageMap(mapPath);
            List<AnalysisOrchestrator.DependencyInfo> depInfos = buildDependencyInfos(packageMap);

            CacheManager cache = new CacheManager(cacheDir.toPath());
            ClientReachabilityAnalyzer reachAnalyzer = new ClientReachabilityAnalyzer();

            String projectJarPath = findProjectJar();
            List<String> pkgNames = parsePackageNames(packageNames);

            // Load previous run for change detection. If compareWith is set,
            // use a historical snapshot instead of the automatic last-run.
            AnalysisSummary previousRun;
            if (compareWith > 0) {
                SnapshotManager snapMgr = new SnapshotManager(
                        historyDir.toPath(), project.getGroupId(), project.getArtifactId());
                ReachableSnapshot snapshot = snapMgr.loadSnapshot(compareWith);
                if (snapshot != null) {
                    getLog().info("Comparing against snapshot '" + snapshot.getLabel() + "'");
                    previousRun = SnapshotManager.toAnalysisSummary(snapshot);
                } else {
                    getLog().warn("Snapshot #" + compareWith + " not found, falling back to last run");
                    previousRun = cache.loadLastRun(project.getGroupId(), project.getArtifactId());
                }
            } else {
                previousRun = cache.loadLastRun(project.getGroupId(), project.getArtifactId());
            }

            if (previousRun != null) {
                List<BoundaryInteraction> prevBoundaries = cache.loadBoundaryInteractions(
                        project.getGroupId(), project.getArtifactId());
                previousRun.setBoundaryInteractions(prevBoundaries);
            }

            AnalysisSummary summary;

            // Deps directory is needed in both paths — the full analysis uses it for
            // the per-dep subprocess, and reachableOnly needs it for SootUp's classpath.
            Path depsDir = prepareDepsDirectory();

            if (reachableOnly) {
                // Skip the expensive per-dependency subprocess calls. The client
                // reachability analysis builds its own call graph with all deps
                // on the classpath, which is enough for the reachable report.
                AnalysisOrchestrator orchestrator = new AnalysisOrchestrator(null, reachAnalyzer, cache);
                summary = orchestrator.analyzeReachableOnly(
                        project.getGroupId(), project.getArtifactId(), project.getVersion(),
                        projectJarPath, pkgNames, mapPath, depInfos, depsDir);
            } else {
                Path analyzerJar = resolveAnalyzerJar();
                DependencyAnalyzer depAnalyzer = new DependencyAnalyzer(analyzerJar, mapPath, depsDir);
                AnalysisOrchestrator orchestrator = new AnalysisOrchestrator(depAnalyzer, reachAnalyzer, cache);
                summary = orchestrator.analyze(
                        project.getGroupId(), project.getArtifactId(), project.getVersion(),
                        projectJarPath, pkgNames, mapPath, depInfos, depsDir);
            }

            // Cache boundary interactions and package map for next run's attribution
            if (summary.getBoundaryInteractions() != null) {
                cache.storeBoundaryInteractions(project.getGroupId(), project.getArtifactId(),
                        summary.getBoundaryInteractions());
            }
            cache.storePackageMap(project.getGroupId(), project.getArtifactId(),
                    loadPackageMap(mapPath));

            ChangeDetector changeDetector = new ChangeDetector();
            ChangeSet changeSet = changeDetector.detectChanges(previousRun, summary);
            lastChangeSet = changeSet;
            lastSummary = summary;

            HtmlReportGenerator reportGen = new HtmlReportGenerator();
            reportGen.generateReports(summary, changeSet, reportDir.toPath(), reachableOnly,
                    previousRun, depChangesOnly, hideRemovals);

            JsonReportWriter jsonWriter = new JsonReportWriter();
            jsonWriter.writeChangesJson(summary, changeSet, reportDir.toPath(),
                    reachableOnly, previousRun);

            if (changeSet.hasPreviousRun() && changeSet.hasChanges()) {
                PomSuggestionGenerator pomGen = new PomSuggestionGenerator();
                Path pomDir = project.getBasedir().toPath();
                pomGen.generateSuggestions(changeSet, summary, previousRun, pomDir);
            }

            writeAttributionOutputs(summary, mapPath);

            CliReporter cli = new CliReporter(getLog());
            cli.printSummary(summary, changeSet, reportDir.toPath(), verbose);

            return summary;

        } catch (IOException e) {
            throw new MojoExecutionException("Analysis failed: " + e.getMessage(), e);
        }
    }

    /**
     * Makes sure the package map JSON exists. If the preprocess goal hasn't
     * run yet, builds the map inline using the same logic.
     */
    private Path ensurePackageMap() throws IOException {
        Path mapPath = packageMapPath.toPath();
        if (Files.exists(mapPath)) {
            getLog().info("Using existing package map: " + mapPath);
            return mapPath;
        }

        // Build it inline since the preprocess goal hasn't run
        getLog().info("Package map not found, building it now...");
        PackageMapBuilder builder = new PackageMapBuilder();
        String projectGid = project.getGroupId();
        List<PackageMapBuilder.ArtifactInfo> artifacts = project.getArtifacts().stream()
                .filter(a -> a.getFile() != null && a.getFile().isFile())
                .filter(a -> !skipSameGroupId || !a.getGroupId().equals(projectGid))
                .filter(a -> !a.getGroupId().startsWith("org.apache.maven"))
                .map(a -> new PackageMapBuilder.ArtifactInfo(
                        a.getFile().toPath(), a.getGroupId(), a.getArtifactId(),
                        a.getType(), a.getClassifier(), a.getVersion()))
                .toList();
        builder.buildAndWrite(artifacts, mapPath);
        return mapPath;
    }

    /**
     * Creates a directory with symbolic links to all resolved dependency JARs.
     * SootUp needs all JARs on the classpath for accurate call graph construction.
     */
    private Path prepareDepsDirectory() throws IOException {
        Path depsDir = Path.of(project.getBuild().getDirectory(), "theo-deps");
        if (Files.exists(depsDir)) {
            // Clean and recreate to ensure freshness
            try (Stream<Path> files = Files.list(depsDir)) {
                files.forEach(f -> {
                    try {
                        Files.deleteIfExists(f);
                    } catch (IOException ignored) {
                        // best-effort cleanup; stale links are harmless
                    }
                });
            }
        }
        Files.createDirectories(depsDir);

        for (Artifact artifact : project.getArtifacts()) {
            File jarFile = artifact.getFile();
            if (jarFile != null && jarFile.isFile() && jarFile.getName().endsWith(".jar")) {
                // Use a unique name to avoid collisions between different artifacts
                String linkName = artifact.getGroupId() + "_" + artifact.getArtifactId()
                        + "_" + artifact.getVersion() + ".jar";
                Path link = depsDir.resolve(linkName);
                if (!Files.exists(link)) {
                    Files.createSymbolicLink(link, jarFile.toPath().toAbsolutePath());
                }
            }
        }

        return depsDir;
    }

    /**
     * Resolves the path to the package-static-analyzer uber-JAR.
     * Tries the explicit parameter first, then falls back to the local Maven repository.
     */
    private Path resolveAnalyzerJar() throws MojoExecutionException {
        if (analyzerJarPath != null && analyzerJarPath.isFile()) {
            return analyzerJarPath.toPath();
        }

        // Fall back to the local Maven repository
        try {
            return DependencyAnalyzer.resolveAnalyzerJar(Path.of(localRepository));
        } catch (Exception e) {
            throw new MojoExecutionException(
                    "Could not find package-static-analyzer JAR. Either build it first "
                    + "(mvn install -pl package-static-analyzer) or set theo.analyzerJarPath.", e);
        }
    }

    /**
     * Builds the list of DependencyInfo objects from resolved Maven artifacts
     * and the package map.
     */
    private List<AnalysisOrchestrator.DependencyInfo> buildDependencyInfos(Map<String, Set<String>> packageMap) {
        // Reverse the package map: for each dependency GAV, collect its packages
        Map<String, Set<String>> gavToPackages = new HashMap<>();
        for (Map.Entry<String, Set<String>> entry : packageMap.entrySet()) {
            String pkg = entry.getKey();
            for (String gav : entry.getValue()) {
                gavToPackages.computeIfAbsent(gav, k -> new HashSet<>()).add(pkg);
            }
        }

        List<AnalysisOrchestrator.DependencyInfo> infos = new ArrayList<>();
        String projectGroupId = project.getGroupId();

        Set<Artifact> artifacts = directOnly ? project.getDependencyArtifacts() : project.getArtifacts();
        if (directOnly) {
            getLog().info("Analyzing direct dependencies only (" + artifacts.size() + " artifacts)");
        }

        for (Artifact artifact : artifacts) {
            if (artifact.getFile() == null || !artifact.getFile().isFile()) {
                continue;
            }

            // Sub-modules of the same project rarely need privilege analysis, and
            // analyzing them slows down the build without adding much value.
            if (skipSameGroupId && artifact.getGroupId().equals(projectGroupId)) {
                getLog().debug("Skipping same-groupId dependency: " + artifact.getId());
                continue;
            }

            // Maven's own libraries are build infrastructure, not application dependencies.
            if (artifact.getGroupId().startsWith("org.apache.maven")) {
                getLog().debug("Skipping Maven infrastructure dependency: " + artifact.getId());
                continue;
            }

            String gavWithType = artifact.getGroupId() + ":" + artifact.getArtifactId()
                    + ":" + artifact.getType()
                    + (artifact.getClassifier() != null ? ":" + artifact.getClassifier() : "")
                    + ":" + artifact.getVersion();

            Set<String> packages = gavToPackages.getOrDefault(gavWithType, Set.of());
            if (packages.isEmpty()) {
                // Try without type/classifier as a simpler lookup
                String simpleGav = artifact.getGroupId() + ":" + artifact.getArtifactId()
                        + ":" + artifact.getVersion();
                packages = gavToPackages.getOrDefault(simpleGav, Set.of());
            }

            // getDependencyTrail() returns the path from the project root to this artifact.
            // Its size minus 1 is the depth (1 = direct, 2+ = transitive).
            List<String> trail = artifact.getDependencyTrail();
            int depth = trail != null ? trail.size() - 1 : 1;

            infos.add(new AnalysisOrchestrator.DependencyInfo(
                    artifact.getGroupId(), artifact.getArtifactId(), artifact.getVersion(),
                    artifact.getType(), artifact.getFile().toPath(), packages,
                    artifact.getScope(), depth,
                    trail != null ? new ArrayList<>(trail) : List.of()
            ));
        }

        return infos;
    }

    /**
     * Finds the compiled JAR of the client project.
     * Tries the Maven artifact first, then the target directory, and finally the classes directory.
     */
    private String findProjectJar() throws MojoExecutionException {
        File artifact = project.getArtifact().getFile();
        if (artifact != null && artifact.isFile()) {
            return artifact.getAbsolutePath();
        }

        // Fallback: look in target directory
        String expectedName = project.getArtifactId() + "-" + project.getVersion() + ".jar";
        File targetJar = new File(project.getBuild().getDirectory(), expectedName);
        if (targetJar.isFile()) {
            return targetJar.getAbsolutePath();
        }

        // Last resort: use the target/classes directory for an unpackaged build
        String classesDir = project.getBuild().getOutputDirectory();
        if (classesDir != null && new File(classesDir).isDirectory()) {
            return classesDir;
        }

        throw new MojoExecutionException("Could not find project artifact. Run 'mvn package' first.");
    }

    /**
     * Loads the package map JSON into a map of package name to set of GAV coordinates.
     */
    @SuppressWarnings("unchecked")
    private Map<String, Set<String>> loadPackageMap(Path mapPath) throws IOException {
        ObjectMapper mapper = new ObjectMapper();
        TypeReference<Map<String, Set<String>>> typeRef = new TypeReference<>() {};
        return mapper.readValue(mapPath.toFile(), typeRef);
    }

    /**
     * Splits a comma-separated string of package names into a clean list.
     */
    private List<String> parsePackageNames(String names) {
        if (names == null || names.isBlank()) {
            return List.of();
        }
        return Arrays.stream(names.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
    }

    /**
     * Writes reachable-detail.json, boundary-interactions.json, and copies
     * the package map to the report directory for downstream attribution scripts.
     */
    private void writeAttributionOutputs(AnalysisSummary summary, Path mapPath) throws IOException {
        Path outDir = reportDir.toPath();
        ObjectMapper mapper = new ObjectMapper();

        if (summary.getReachableEntries() != null) {
            mapper.writerWithDefaultPrettyPrinter().writeValue(
                    outDir.resolve("reachable-detail.json").toFile(),
                    summary.getReachableEntries());
        }

        if (summary.getBoundaryInteractions() != null) {
            mapper.writerWithDefaultPrettyPrinter().writeValue(
                    outDir.resolve("boundary-interactions.json").toFile(),
                    summary.getBoundaryInteractions());
        }

        Files.copy(mapPath, outDir.resolve("theo-package-map.json"), StandardCopyOption.REPLACE_EXISTING);
    }

    /**
     * Fails the build when failOnChange is enabled and there are additions or
     * modifications to reachable sensitive APIs.
     */
    protected void checkFailOnChange() throws MojoFailureException {
        if (!failOnChange || lastChangeSet == null || !lastChangeSet.hasPreviousRun()) {
            return;
        }

        if (lastSummary == null) return;

        boolean hasReachableAdditions = false;
        int addedCount = 0;
        int modifiedDepCount = 0;

        for (DependencyReport added : lastChangeSet.getAddedDependencies()) {
            long reachable = added.getSensitiveApis().stream()
                    .filter(api -> lastSummary.isReachable(added.gav(), api.sensitiveApi()))
                    .count();
            if (reachable > 0) {
                hasReachableAdditions = true;
                addedCount += reachable;
            }
        }

        for (ChangeSet.DependencyChange mod : lastChangeSet.getModifiedDependencies()) {
            long reachableAdded = mod.addedApis().stream()
                    .filter(api -> lastSummary.isReachable(mod.gav(), api.sensitiveApi()))
                    .count();
            if (reachableAdded > 0) {
                hasReachableAdditions = true;
                addedCount += reachableAdded;
                modifiedDepCount++;
            }
        }

        if (hasReachableAdditions) {
            String pomSuggestion = project.getBasedir().toPath()
                    .resolve("pom-theo-suggestions.xml").toString();
            throw new MojoFailureException(
                    "Reachable sensitive API changes detected: " + addedCount + " new APIs across "
                    + (lastChangeSet.getAddedDependencies().size() + modifiedDepCount)
                    + " dependencies. Review changes.html and consider applying suggestions from "
                    + pomSuggestion
                    + ". To proceed, update the baseline with theo:snapshot or disable with -Dtheo.failOnChange=false.");
        }
    }
}
