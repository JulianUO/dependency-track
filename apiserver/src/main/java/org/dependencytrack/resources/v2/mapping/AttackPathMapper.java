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
package org.dependencytrack.resources.v2.mapping;

import org.dependencytrack.api.v2.model.GetProjectAttackPathsResponse;
import org.dependencytrack.api.v2.model.GetProjectAttackPathsResponseChain;
import org.dependencytrack.api.v2.model.GetProjectAttackPathsResponseFinding;
import org.dependencytrack.api.v2.model.GetProjectAttackPathsResponseStep;
import org.dependencytrack.api.v2.model.GetProjectAttackPathsResponseVector;
import org.dependencytrack.attackpath.AttackChain;
import org.dependencytrack.attackpath.AttackPathAnalyzer;
import org.dependencytrack.attackpath.AttackVectorCatalog.AttackVector;
import org.dependencytrack.attackpath.Capability;
import org.dependencytrack.attackpath.Condition;
import org.dependencytrack.attackpath.ProjectFinding;
import org.dependencytrack.model.Severity;
import org.dependencytrack.model.Vulnerability;
import org.dependencytrack.model.VulnerabilityAlias;
import org.dependencytrack.persistence.jdbi.FindingDao.AttackPathFindingRow;
import org.jspecify.annotations.NullMarked;

import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Stream;

/// @since 5.3.0
@NullMarked
public final class AttackPathMapper {

    private AttackPathMapper() {}

    public static List<ProjectFinding> mapFindings(List<AttackPathFindingRow> rows) {
        return rows.stream().map(AttackPathMapper::mapFinding).toList();
    }

    public static GetProjectAttackPathsResponse mapResponse(
            AttackPathAnalyzer.Result result, List<AttackVector> vectors) {
        return GetProjectAttackPathsResponse.builder()
                .chains(result.chains().stream().map(AttackPathMapper::mapChain).toList())
                .attackVectors(vectors.stream().map(AttackPathMapper::mapVector).toList())
                .analyzedFindingCount(result.analyzedFindings())
                .unanalyzedFindingCount(result.unanalyzedFindings())
                .build();
    }

    private static ProjectFinding mapFinding(AttackPathFindingRow row) {
        return new ProjectFinding(
                row.componentUuid(),
                row.componentName(),
                row.componentVersion(),
                row.vulnUuid(),
                row.vulnSource().name(),
                row.vulnId(),
                vulnerabilityKey(row),
                row.vulnSeverity() != null ? row.vulnSeverity() : Severity.UNASSIGNED,
                row.cwes() != null ? Set.copyOf(row.cwes()) : Set.of(),
                row.cvssVector(),
                row.epssScore() != null ? row.epssScore().doubleValue() : null,
                row.kev(),
                "OPTIONAL".equals(row.componentScope()));
    }

    /// The same key for every record of a vulnerability: its CVE if it has one,
    /// else the smallest identifier among itself and its aliases.
    private static String vulnerabilityKey(AttackPathFindingRow row) {
        final List<VulnerabilityAlias> aliases = row.vulnAliasesJson();
        if (row.vulnSource() == Vulnerability.Source.NVD || aliases == null) {
            return row.vulnId();
        }

        return aliases.stream()
                .map(VulnerabilityAlias::getCveId)
                .filter(Objects::nonNull)
                .sorted()
                .findFirst()
                .orElseGet(() -> Stream.concat(
                                Stream.of(row.vulnId()),
                                aliases.stream().flatMap(alias -> Stream.of(alias.getGhsaId(), alias.getOsvId())))
                        .filter(Objects::nonNull)
                        .sorted()
                        .findFirst()
                        .orElseThrow());
    }

    private static GetProjectAttackPathsResponseChain mapChain(AttackChain chain) {
        return GetProjectAttackPathsResponseChain.builder()
                .combinedSeverity(GetProjectAttackPathsResponseChain.CombinedSeverityEnum.fromValue(
                        chain.combinedSeverity().name()))
                .requiresUserInteraction(chain.requiresUserInteraction())
                .conditions(chain.conditions().stream()
                        .map(Condition::name)
                        .map(GetProjectAttackPathsResponseChain.ConditionsEnum::fromValue)
                        .toList())
                .steps(chain.steps().stream().map(AttackPathMapper::mapStep).toList())
                .breakStepIndex(chain.breakStepIndex())
                .build();
    }

    private static GetProjectAttackPathsResponseStep mapStep(AttackChain.Step step) {
        return GetProjectAttackPathsResponseStep.builder()
                .finding(mapResponseFinding(step.finding()))
                .requires(step.requires().stream()
                        .map(Capability::name)
                        .map(GetProjectAttackPathsResponseStep.RequiresEnum::fromValue)
                        .toList())
                .grants(step.grants().stream()
                        .map(Capability::name)
                        .map(GetProjectAttackPathsResponseStep.GrantsEnum::fromValue)
                        .toList())
                .candidateCount(step.candidateCount())
                .candidates(step.candidates().stream()
                        .map(AttackPathMapper::mapResponseFinding)
                        .toList())
                .build();
    }

    private static GetProjectAttackPathsResponseFinding mapResponseFinding(ProjectFinding finding) {
        return GetProjectAttackPathsResponseFinding.builder()
                .componentUuid(finding.componentUuid())
                .componentName(finding.componentName())
                .componentVersion(finding.componentVersion())
                .vulnerabilityUuid(finding.vulnerabilityUuid())
                .source(finding.source())
                .vulnId(finding.vulnId())
                .severity(finding.severity().name())
                .cvssVector(finding.cvssVector())
                .epssScore(finding.epssScore())
                .isKev(finding.kev())
                .build();
    }

    private static GetProjectAttackPathsResponseVector mapVector(AttackVector vector) {
        return GetProjectAttackPathsResponseVector.builder()
                .capecId(vector.pattern().id())
                .name(vector.pattern().name())
                .description(vector.pattern().description())
                .likelihood(vector.pattern().likelihood())
                .typicalSeverity(vector.pattern().severity())
                .cweIds(vector.matchedCwes())
                .attackTechniqueIds(vector.pattern().attackTechniques())
                .prerequisites(vector.pattern().prerequisites())
                .mitigations(vector.pattern().mitigations())
                .findingCount(vector.findingCount())
                .build();
    }
}
