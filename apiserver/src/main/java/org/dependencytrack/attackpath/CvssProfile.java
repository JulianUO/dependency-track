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

import org.jspecify.annotations.Nullable;

import java.util.EnumSet;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/// The parts of a CVSS v2, v3, or v4 vector that matter for chaining.
///
/// Impact values are those of the vulnerable system. For v4, a high impact on
/// subsequent systems counts as high impact too.
record CvssProfile(
        Set<Capability> requires,
        boolean requiresUserInteraction,
        boolean requiresSpecificConditions,
        Impact confidentiality,
        Impact integrity,
        Impact availability) {

    enum Impact {
        NONE,
        LOW,
        HIGH
    }

    /// @return The profile, or `null` when the vector is absent, not understood,
    ///         or requires physical access, which cannot be chained remotely.
    static @Nullable CvssProfile parse(@Nullable String vector) {
        if (vector == null || vector.isBlank()) {
            return null;
        }

        final var metrics = new HashMap<String, String>();
        for (final String part : vector.replace("(", "").replace(")", "").split("/")) {
            final int separator = part.indexOf(':');
            if (separator > 0) {
                metrics.put(
                        part.substring(0, separator),
                        part.substring(separator + 1).trim());
            }
        }

        final String attackVector = metrics.get("AV");
        if (attackVector == null || "P".equals(attackVector) || !hasImpactMetrics(metrics)) {
            return null;
        }

        final var requires = EnumSet.noneOf(Capability.class);
        if ("A".equals(attackVector)) {
            requires.add(Capability.INTERNAL_NETWORK);
        } else if ("L".equals(attackVector)) {
            requires.add(Capability.CODE_EXECUTION);
        }

        // PR exists since v3. v2 only knows whether authentication is needed.
        final String privileges = metrics.get("PR");
        final String authentication = metrics.get("Au");
        if ("L".equals(privileges) || "S".equals(authentication) || "M".equals(authentication)) {
            requires.add(Capability.USER_ACCESS);
        } else if ("H".equals(privileges)) {
            requires.add(Capability.ADMIN_ACCESS);
        }

        final String userInteraction = metrics.get("UI");

        return new CvssProfile(
                requires,
                userInteraction != null && !"N".equals(userInteraction),
                // High attack complexity, or attack requirements in v4.
                "H".equals(metrics.get("AC")) || "P".equals(metrics.get("AT")),
                max(impact(metrics, "C"), impact(metrics, "VC"), impact(metrics, "SC")),
                max(impact(metrics, "I"), impact(metrics, "VI"), impact(metrics, "SI")),
                max(impact(metrics, "A"), impact(metrics, "VA"), impact(metrics, "SA")));
    }

    private static boolean hasImpactMetrics(Map<String, String> metrics) {
        return metrics.containsKey("C") || metrics.containsKey("VC");
    }

    private static Impact impact(Map<String, String> metrics, String name) {
        return switch (metrics.get(name)) {
            // H is "high" since v3. v2 uses C for "complete" and P for "partial".
            case "H", "C" -> Impact.HIGH;
            case "L", "P" -> Impact.LOW;
            case null, default -> Impact.NONE;
        };
    }

    private static Impact max(Impact first, Impact second, Impact third) {
        final Impact highest = first.compareTo(second) >= 0 ? first : second;
        return highest.compareTo(third) >= 0 ? highest : third;
    }
}
