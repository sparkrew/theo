package io.github.chains_project.theo.theo_commons;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/**
 * This class provides methods to match package names with Maven coordinates.
 * It finds the best matching Maven coordinate based on the number of segments
 * that match between the package name and the Maven coordinates.
 */
public class PackageMatcher {

    private static final Logger log = LoggerFactory.getLogger(PackageMatcher.class);
    private static final ObjectMapper objectMapper = new ObjectMapper();
    private static final Map<String, List<String>> dependencyMap = new HashMap<>();
    private static boolean loaded = false;

    private static List<String> ignoredPrefixes = Arrays.asList(
            "java.", "jdk.", "javax.", "sun.", "jakarta.", "com.sun."
    );

    public static String getDependencyName(String packageName, Path packageMap) {
        if (!loaded) {
            loadDependencyMap(packageMap);
        }
        if (packageName == null || packageName.isEmpty()) {
            return null;
        }
        List<String> packageNames = dependencyMap.get(packageName);
        if (packageNames == null || packageNames.isEmpty()) {
            return null;
        }
        String dependency = packageNames.get(0);
        if (dependency != null) {
            String[] parts = dependency.split(":");
            if (parts.length >= 4) {
                return parts[0] + "." + parts[1] + ":" + parts[3];
            } else {
                log.error("Invalid dependency format for package '{}': {}", packageName, dependency);
                return dependency;
            }
        }
        log.error("Package '{}' not found in the dependency map. ", packageName);
        return null;
    }

    /**
     * Returns all dependency GAs (groupId.artifactId format) that share the
     * given package name. Used to detect package map conflicts where multiple
     * deps own the same Java package.
     */
    public static List<String> getAllDependencyGas(String packageName, Path packageMap) {
        if (!loaded) {
            loadDependencyMap(packageMap);
        }
        if (packageName == null || packageName.isEmpty()) {
            return List.of();
        }
        List<String> gavs = dependencyMap.get(packageName);
        if (gavs == null || gavs.size() <= 1) {
            return List.of();
        }
        List<String> result = new ArrayList<>();
        for (String gav : gavs) {
            String[] parts = gav.split(":");
            if (parts.length >= 2) {
                result.add(parts[0] + "." + parts[1]);
            }
        }
        return result;
    }

    public static void reset() {
        dependencyMap.clear();
        loaded = false;
    }

    private static void loadDependencyMap(Path packageMap) {
        try {
            if (packageMap == null || !Files.exists(packageMap)) {
                log.warn("Package map file does not exist: {}", packageMap);
                return;
            }
            dependencyMap.clear();
            try (InputStream inputStream = Files.newInputStream(packageMap)) {
                Map<String, List<String>> loadedMap = objectMapper.readValue(inputStream, new TypeReference<>() {});
                dependencyMap.putAll(loadedMap);
                log.info("Successfully loaded package dependency map from: {}", packageMap);
            }
        } catch (IOException e) {
            log.error("Error reading package-dependency-map from file: {}", packageMap, e);
        }
        loaded = true;
    }

    /**
     * Loads ignored prefixes from a predefined list and adds the provided package name.
     *
     * @param packageName A single package name to add to the ignored set.
     * @return A set of ignored prefixes.
     */
    public static Set<String> loadIgnoredPrefixes(String packageName) {
        return loadIgnoredPrefixes(packageName == null ? List.of() : List.of(packageName));
    }

    /**
     * Loads ignored prefixes from a predefined list and adds all provided package names.
     * This supports multiple package names for projects that span several base packages
     * (e.g. org.apache.pdfbox and org.apache.xmpbox).
     *
     * @param packageNames The package names to add to the ignored set.
     * @return A set of ignored prefixes.
     */
    public static Set<String> loadIgnoredPrefixes(List<String> packageNames) {
        Set<String> prefixes = new HashSet<>(ignoredPrefixes);
        for (String packageName : packageNames) {
            if (packageName != null && !packageName.trim().isEmpty()) {
                String normalizedPackage = packageName.trim();
                if (!normalizedPackage.endsWith(".")) {
                    normalizedPackage += ".";
                }
                prefixes.add(normalizedPackage);
            }
        }
        return prefixes;
    }
}

