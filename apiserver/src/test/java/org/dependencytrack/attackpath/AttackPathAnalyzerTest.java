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

import org.dependencytrack.model.Severity;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class AttackPathAnalyzerTest {

    private static final String LEAKS_CREDENTIALS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";
    private static final String DESERIALIZATION_NEEDING_LOGIN = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N";

    private final AttackPathAnalyzer analyzer = new AttackPathAnalyzer();

    @Test
    void shouldReportTwoMediumFindingsAsCriticalWhenOneEnablesTheOther() {
        final var leak = finding("CVE-1", Severity.MEDIUM, 532, LEAKS_CREDENTIALS);
        final var deserialization = finding("CVE-2", Severity.MEDIUM, 502, DESERIALIZATION_NEEDING_LOGIN);

        final var result = analyzer.analyze(List.of(deserialization, leak));

        assertThat(result.chains()).singleElement().satisfies(chain -> {
            assertThat(chain.combinedSeverity()).isEqualTo(Severity.CRITICAL);
            assertThat(chain.requiresUserInteraction()).isFalse();
            assertThat(chain.steps())
                    .extracting(step -> step.finding().vulnId())
                    .containsExactly("CVE-1", "CVE-2");
            assertThat(chain.steps().getFirst().grants()).containsExactly(Capability.USER_ACCESS);
            assertThat(chain.steps().getLast().requires()).containsExactly(Capability.USER_ACCESS);
        });
        assertThat(result.analyzedFindings()).isEqualTo(2);
        assertThat(result.unanalyzedFindings()).isZero();
    }

    @Test
    void shouldNotChainWhenNoFindingGrantsWhatTheOtherRequires() {
        final var denialOfService =
                finding("CVE-1", Severity.MEDIUM, 400, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H");
        final var deserialization = finding("CVE-2", Severity.MEDIUM, 502, DESERIALIZATION_NEEDING_LOGIN);

        assertThat(analyzer.analyze(List.of(denialOfService, deserialization)).chains())
                .isEmpty();
    }

    @Test
    void shouldNotEscalateWhenTheUnlockedStepHasLowImpact() {
        final var leak = finding("CVE-1", Severity.MEDIUM, 532, LEAKS_CREDENTIALS);
        final var minor = finding("CVE-2", Severity.MEDIUM, 502, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N");

        assertThat(analyzer.analyze(List.of(leak, minor)).chains()).isEmpty();
    }

    @Test
    void shouldFlagAndRankLastChainsThatDependOnSpecificConditions() {
        final var gadget = finding("CVE-1", Severity.HIGH, 502, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H");
        final var leak = finding("CVE-2", Severity.MEDIUM, 532, LEAKS_CREDENTIALS);
        final var deserialization = finding("CVE-3", Severity.MEDIUM, 502, DESERIALIZATION_NEEDING_LOGIN);

        final var chains =
                analyzer.analyze(List.of(gadget, leak, deserialization)).chains();

        assertThat(chains)
                .first()
                .satisfies(chain -> assertThat(chain.conditions()).isEmpty());
        assertThat(chains)
                .filteredOn(chain -> chain.steps().getFirst().finding().vulnId().equals("CVE-1"))
                .isNotEmpty()
                .allSatisfy(chain -> assertThat(chain.conditions()).containsExactly(Condition.SPECIFIC_CONDITIONS));
    }

    @Test
    void shouldNotStartChainWithFindingThatRequiresAccess() {
        final var first = finding("CVE-1", Severity.MEDIUM, 532, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N");
        final var second = finding("CVE-2", Severity.MEDIUM, 502, DESERIALIZATION_NEEDING_LOGIN);

        assertThat(analyzer.analyze(List.of(first, second)).chains()).isEmpty();
    }

    @Test
    void shouldCapSeverityAtHighWhenChainRequiresUserInteraction() {
        final var crossSiteScripting =
                finding("CVE-1", Severity.MEDIUM, 79, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N");
        final var deserialization = finding("CVE-2", Severity.MEDIUM, 502, DESERIALIZATION_NEEDING_LOGIN);

        assertThat(analyzer.analyze(List.of(crossSiteScripting, deserialization))
                        .chains())
                .singleElement()
                .satisfies(chain -> {
                    assertThat(chain.combinedSeverity()).isEqualTo(Severity.HIGH);
                    assertThat(chain.requiresUserInteraction()).isTrue();
                });
    }

    @Test
    void shouldFindThreeStepChain() {
        final var requestForgery =
                finding("CVE-1", Severity.MEDIUM, 918, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N");
        final var internalLeak = finding("CVE-2", Severity.MEDIUM, 200, "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N");
        final var deserialization = finding("CVE-3", Severity.MEDIUM, 502, DESERIALIZATION_NEEDING_LOGIN);

        final var result = analyzer.analyze(List.of(deserialization, internalLeak, requestForgery));

        assertThat(result.chains()).anySatisfy(chain -> {
            assertThat(chain.combinedSeverity()).isEqualTo(Severity.CRITICAL);
            assertThat(chain.steps())
                    .extracting(step -> step.finding().vulnId())
                    .containsExactly("CVE-1", "CVE-2", "CVE-3");
        });
    }

    @Test
    void shouldGroupInterchangeableFindingsAndSuggestWhereToBreakTheChain() {
        final var leak = finding("CVE-1", Severity.MEDIUM, 532, LEAKS_CREDENTIALS);
        final var exploitedLeak = finding("CVE-2", Severity.MEDIUM, 532, LEAKS_CREDENTIALS, true);
        final var deserialization = finding("CVE-3", Severity.MEDIUM, 502, DESERIALIZATION_NEEDING_LOGIN);

        assertThat(analyzer.analyze(List.of(leak, exploitedLeak, deserialization))
                        .chains())
                .singleElement()
                .satisfies(chain -> {
                    assertThat(chain.steps().getFirst().finding().vulnId()).isEqualTo("CVE-2");
                    assertThat(chain.steps().getFirst().candidateCount()).isEqualTo(2);
                    assertThat(chain.breakStepIndex()).isEqualTo(1);
                });
    }

    @Test
    void shouldNotChainVulnerabilityWithItsOwnAlias() {
        final var fromNvd = finding("CVE-1", Severity.MEDIUM, 532, LEAKS_CREDENTIALS);
        final var fromGitHub = new ProjectFinding(
                UUID.randomUUID(),
                "other",
                "1.0",
                UUID.randomUUID(),
                "GITHUB",
                "GHSA-1",
                "CVE-1",
                Severity.MEDIUM,
                Set.of(502),
                DESERIALIZATION_NEEDING_LOGIN,
                null,
                false,
                false);

        assertThat(analyzer.analyze(List.of(fromNvd, fromGitHub)).chains()).isEmpty();
    }

    @Test
    void shouldCountFindingsWithoutUsableVector() {
        final var withoutVector = finding("CVE-1", Severity.MEDIUM, 532, null);
        final var physical = finding("CVE-2", Severity.MEDIUM, 532, "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N");

        final var result = analyzer.analyze(List.of(withoutVector, physical));

        assertThat(result.analyzedFindings()).isZero();
        assertThat(result.unanalyzedFindings()).isEqualTo(2);
    }

    @Test
    void shouldUnderstandCvssV2AndV4Vectors() {
        final var leak = finding("CVE-1", Severity.MEDIUM, 532, "(AV:N/AC:L/Au:N/C:P/I:N/A:N)");
        final var deserialization = finding(
                "CVE-2", Severity.MEDIUM, 502, "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:H/VA:N/SC:N/SI:N/SA:N");

        assertThat(analyzer.analyze(List.of(leak, deserialization)).chains())
                .singleElement()
                .satisfies(chain -> assertThat(chain.combinedSeverity()).isEqualTo(Severity.CRITICAL));
    }

    @Test
    void shouldMatchAttackPatternsByWeakness() {
        final var finding = finding("CVE-1", Severity.MEDIUM, 89, LEAKS_CREDENTIALS);

        assertThat(AttackVectorCatalog.getInstance().match(List.of(finding)))
                .isNotEmpty()
                .anySatisfy(vector -> {
                    assertThat(vector.pattern().id()).isEqualTo(66);
                    assertThat(vector.matchedCwes()).containsExactly(89);
                    assertThat(vector.findingCount()).isEqualTo(1);
                });
    }

    private static ProjectFinding finding(String vulnId, Severity severity, int cwe, String vector) {
        return finding(vulnId, severity, cwe, vector, false);
    }

    private static ProjectFinding finding(String vulnId, Severity severity, int cwe, String vector, boolean kev) {
        return new ProjectFinding(
                UUID.randomUUID(),
                "component-" + vulnId,
                "1.0",
                UUID.randomUUID(),
                "NVD",
                vulnId,
                vulnId,
                severity,
                Set.of(cwe),
                vector,
                null,
                kev,
                false);
    }
}
