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

import java.util.List;
import java.util.Set;

/// Findings that are more severe in combination than each of them is alone.
///
/// A chain stands for a pattern: each step has interchangeable findings, of
/// which the most likely to be exploited is shown.
///
/// @param conditions     What must also be true for the chain to work. Empty if nothing is known.
/// @param breakStepIndex Index of the step with the fewest interchangeable findings.
///                       Fixing all of them removes the chain.
/// @since 5.3.0
public record AttackChain(
        Severity combinedSeverity,
        boolean requiresUserInteraction,
        Set<Condition> conditions,
        List<Step> steps,
        int breakStepIndex) {

    /// @param candidateCount Number of findings that can play this step.
    /// @param candidates     Up to [AttackPathAnalyzer#MAX_CANDIDATES] of them.
    public record Step(
            ProjectFinding finding,
            Set<Capability> requires,
            Set<Capability> grants,
            int candidateCount,
            List<ProjectFinding> candidates) {}
}
