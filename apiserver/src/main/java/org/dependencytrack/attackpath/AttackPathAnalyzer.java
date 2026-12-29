/*
 * This file is part of Dependency-Track.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) OWASP Foundation. All Rights Reserved.
 */
package org.dependencytrack.attackpath;

import org.dependencytrack.attackpath.CvssProfile.Impact;
import org.dependencytrack.model.Severity;
import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/// Finds chains of two or three findings that start with no access at all,
/// where each further step needs what the previous ones grant.
///
/// Findings with the same requirements, grants, and severity are interchangeable.
/// Chains are searched over these groups rather than over findings, so that the
/// cost does not grow with the square or cube of the number of findings.
///
/// @since 5.3.0
public final class AttackPathAnalyzer {

    static final int MAX_CHAINS = 50;
    static final int MAX_CANDIDATES = 20;

    /// @param analyzedFindings   Findings that took part in the analysis.
    /// @param unanalyzedFindings Findings without a usable CVSS vector.
    public record Result(List<AttackChain> chains, int analyzedFindings, int unanalyzedFindings) {}

    private record Signature(
            Set<Capability> requires,
            Set<Capability> grants,
            boolean highImpact,
            boolean userInteraction,
            Set<Condition> conditions,
            Severity severity) {}

    private record Group(Signature signature, List<ProjectFinding> findings) {}

    private static final Comparator<ProjectFinding> MOST_LIKELY_FIRST = Comparator.comparing(ProjectFinding::kev)
            .reversed()
            .thenComparing(AttackPathAnalyzer::epss, Comparator.reverseOrder())
            .thenComparing(ProjectFinding::vulnId)
            .thenComparing(ProjectFinding::componentUuid);

    private static final Comparator<AttackChain> WORST_FIRST = Comparator.<AttackChain>comparingInt(
                    chain -> chain.combinedSeverity().getLevel())
            .reversed()
            // Chains that are known to depend on something else come after those that are not.
            .thenComparing(chain -> !chain.conditions().isEmpty())
            .thenComparing(Comparator.<AttackChain>comparingLong(chain -> chain.steps().stream()
                            .filter(step -> step.finding().kev())
                            .count())
                    .reversed())
            // A chain is only as likely as its least likely step.
            .thenComparing(Comparator.<AttackChain>comparingDouble(chain -> chain.steps().stream()
                            .mapToDouble(step -> epss(step.finding()))
                            .min()
                            .orElse(0))
                    .reversed())
            .thenComparingInt(chain -> chain.steps().size())
            .thenComparing(chain ->
                    chain.steps().stream().map(step -> step.finding().vulnId()).reduce("", String::concat));

    public Result analyze(Collection<ProjectFinding> findings) {
        final var findingsBySignature = new LinkedHashMap<Signature, List<ProjectFinding>>();
        int analyzed = 0;
        for (final ProjectFinding finding : deduplicate(findings)) {
            final Signature signature = signatureOf(finding);
            if (signature != null) {
                analyzed++;
                findingsBySignature
                        .computeIfAbsent(signature, _ -> new ArrayList<>())
                        .add(finding);
            }
        }
        final int unanalyzed = deduplicate(findings).size() - analyzed;

        final List<Group> groups = findingsBySignature.entrySet().stream()
                // A critical finding cannot be made worse by combining it.
                .filter(entry -> entry.getKey().severity() != Severity.CRITICAL)
                .map(entry -> new Group(
                        entry.getKey(),
                        entry.getValue().stream().sorted(MOST_LIKELY_FIRST).toList()))
                .toList();

        final var chains = new ArrayList<AttackChain>();
        for (final Group first : groups) {
            if (!first.signature().requires().isEmpty()) {
                continue;
            }

            final Set<Capability> afterFirst =
                    CapabilityRules.expand(first.signature().grants());
            for (final Group second : groups) {
                if (!needs(second, afterFirst)) {
                    continue;
                }

                final Severity pairSeverity = combinedSeverity(List.of(first, second));
                addChain(chains, List.of(first, second), pairSeverity);

                final Set<Capability> afterSecond =
                        union(afterFirst, second.signature().grants());
                for (final Group third : groups) {
                    // Skip if the second step is not needed to reach the third.
                    if (!needs(third, afterSecond)
                            || afterFirst.containsAll(third.signature().requires())) {
                        continue;
                    }

                    final List<Group> path = List.of(first, second, third);
                    final Severity severity = combinedSeverity(path);
                    if (severity.getLevel() > pairSeverity.getLevel()
                            || pairSeverity.getLevel() <= maxSeverity(path.subList(0, 2))) {
                        addChain(chains, path, severity);
                    }
                }
                keepWorst(chains, MAX_CHAINS * 20);
            }
        }

        keepWorst(chains, 0);
        return new Result(List.copyOf(chains), analyzed, unanalyzed);
    }

    /// Sorts the chains and drops all but the worst ones, once there are more than the given number.
    private static void keepWorst(List<AttackChain> chains, int threshold) {
        if (chains.size() > threshold) {
            chains.sort(WORST_FIRST);
            chains.subList(Math.min(chains.size(), MAX_CHAINS), chains.size()).clear();
        }
    }

    /// The same vulnerability may be reported for a component by multiple sources.
    /// Keep the most severe report that has a vector.
    private static Collection<ProjectFinding> deduplicate(Collection<ProjectFinding> findings) {
        final Comparator<ProjectFinding> preference = Comparator.<ProjectFinding, Boolean>comparing(
                        finding -> finding.cvssVector() != null)
                .thenComparingInt(finding -> finding.severity().getLevel())
                .thenComparing(ProjectFinding::source);
        final var unique = new LinkedHashMap<Map.Entry<Object, String>, ProjectFinding>();
        for (final ProjectFinding finding : findings) {
            unique.merge(
                    Map.entry(finding.componentUuid(), finding.vulnerabilityKey()),
                    finding,
                    (left, right) -> preference.compare(left, right) >= 0 ? left : right);
        }

        return unique.values();
    }

    private static @Nullable Signature signatureOf(ProjectFinding finding) {
        final CvssProfile profile = CvssProfile.parse(finding.cvssVector());
        if (profile == null) {
            return null;
        }

        return new Signature(
                profile.requires(),
                CapabilityRules.grants(finding.cwes(), profile),
                profile.confidentiality() == Impact.HIGH || profile.integrity() == Impact.HIGH,
                profile.requiresUserInteraction(),
                conditionsOf(finding, profile),
                finding.severity());
    }

    private static Set<Condition> conditionsOf(ProjectFinding finding, CvssProfile profile) {
        final var conditions = EnumSet.noneOf(Condition.class);
        if (profile.requiresSpecificConditions()) {
            conditions.add(Condition.SPECIFIC_CONDITIONS);
        }
        if (finding.optionalDependency()) {
            conditions.add(Condition.OPTIONAL_DEPENDENCY);
        }

        return conditions;
    }

    private static boolean needs(Group group, Set<Capability> held) {
        final Set<Capability> requires = group.signature().requires();
        return !requires.isEmpty() && held.containsAll(requires);
    }

    private static Set<Capability> union(Set<Capability> held, Set<Capability> granted) {
        final var union = EnumSet.noneOf(Capability.class);
        union.addAll(held);
        union.addAll(granted);
        return CapabilityRules.expand(union);
    }

    private static Severity combinedSeverity(List<Group> path) {
        Set<Capability> held = EnumSet.noneOf(Capability.class);
        boolean userInteraction = false;
        for (final Group group : path) {
            held = union(held, group.signature().grants());
            userInteraction |= group.signature().userInteraction();
        }

        final boolean takeover = held.contains(Capability.CODE_EXECUTION) || held.contains(Capability.ADMIN_ACCESS);
        // What matters is the impact of the step that the chain unlocks.
        // Impact of the earlier steps is already possible without the chain.
        if (!path.getLast().signature().highImpact()) {
            return Severity.MEDIUM;
        }

        return takeover && !userInteraction ? Severity.CRITICAL : Severity.HIGH;
    }

    private static int maxSeverity(List<Group> path) {
        return path.stream()
                .mapToInt(group -> group.signature().severity().getLevel())
                .max()
                .orElse(0);
    }

    /// Adds the chain, if combining its steps makes things worse.
    private static void addChain(List<AttackChain> chains, List<Group> path, Severity combinedSeverity) {
        if (combinedSeverity.getLevel() <= maxSeverity(path)) {
            return;
        }

        final var usedVulnerabilities = new HashSet<String>();
        final var steps = new ArrayList<AttackChain.Step>(path.size());
        int breakStepIndex = 0;
        boolean userInteraction = false;
        final var conditions = EnumSet.noneOf(Condition.class);
        for (final Group group : path) {
            final ProjectFinding representative = group.findings().stream()
                    .filter(finding -> !usedVulnerabilities.contains(finding.vulnerabilityKey()))
                    .findFirst()
                    .orElse(null);
            if (representative == null) {
                return;
            }

            usedVulnerabilities.add(representative.vulnerabilityKey());
            userInteraction |= group.signature().userInteraction();
            conditions.addAll(group.signature().conditions());
            steps.add(new AttackChain.Step(
                    representative,
                    group.signature().requires(),
                    group.signature().grants(),
                    group.findings().size(),
                    group.findings().subList(0, Math.min(group.findings().size(), MAX_CANDIDATES))));
            if (group.findings().size() < steps.get(breakStepIndex).candidateCount()) {
                breakStepIndex = steps.size() - 1;
            }
        }

        chains.add(new AttackChain(combinedSeverity, userInteraction, conditions, List.copyOf(steps), breakStepIndex));
    }

    private static double epss(ProjectFinding finding) {
        return finding.epssScore() != null ? finding.epssScore() : 0;
    }
}
