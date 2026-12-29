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

import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/// Derives what exploiting a vulnerability grants an attacker, from its
/// weaknesses (CWE) and CVSS impact. This is inference, not proof.
final class CapabilityRules {

    private static final Set<Integer> CODE_INJECTION = Set.of(77, 78, 94, 95, 96, 98, 434, 470, 502, 917, 1321, 1336);
    private static final Set<Integer> MEMORY_CORRUPTION = Set.of(119, 120, 121, 122, 416, 787, 843);
    private static final Set<Integer> REQUEST_FORGERY = Set.of(441, 444, 611, 918);
    private static final Set<Integer> AUTHENTICATION =
            Set.of(256, 257, 260, 287, 288, 290, 294, 306, 307, 312, 319, 321, 347, 384, 522, 532, 798, 1391);
    private static final Set<Integer> DISCLOSURE = Set.of(22, 23, 36, 73, 89, 125, 200, 209, 538, 611);
    private static final Set<Integer> SESSION_HIJACKING = Set.of(79, 352);
    private static final Set<Integer> AUTHORIZATION = Set.of(89, 250, 266, 269, 285, 287, 306, 639, 732, 862, 863);

    private CapabilityRules() {}

    static Set<Capability> grants(Set<Integer> cwes, CvssProfile profile) {
        final Impact confidentiality = profile.confidentiality();
        final Impact integrity = profile.integrity();
        final boolean anyImpact = confidentiality != Impact.NONE || integrity != Impact.NONE;
        final boolean totalImpact =
                confidentiality == Impact.HIGH && integrity == Impact.HIGH && profile.availability() == Impact.HIGH;
        final var grants = EnumSet.noneOf(Capability.class);

        if (totalImpact
                || (matches(cwes, CODE_INJECTION) && (confidentiality == Impact.HIGH || integrity == Impact.HIGH))
                || (matches(cwes, MEMORY_CORRUPTION) && integrity == Impact.HIGH)) {
            grants.add(Capability.CODE_EXECUTION);
        }
        if (matches(cwes, REQUEST_FORGERY)) {
            grants.add(Capability.INTERNAL_NETWORK);
        }
        if ((matches(cwes, AUTHENTICATION) && anyImpact)
                || (matches(cwes, DISCLOSURE) && confidentiality == Impact.HIGH)
                || (matches(cwes, SESSION_HIJACKING) && anyImpact)) {
            grants.add(Capability.USER_ACCESS);
        }
        if (matches(cwes, AUTHORIZATION) && integrity == Impact.HIGH) {
            grants.add(Capability.ADMIN_ACCESS);
        }

        return grants;
    }

    /// Adds the capabilities that are implied by the given ones.
    static Set<Capability> expand(Set<Capability> capabilities) {
        if (capabilities.contains(Capability.CODE_EXECUTION)) {
            return EnumSet.allOf(Capability.class);
        }

        final var expanded = EnumSet.noneOf(Capability.class);
        expanded.addAll(capabilities);
        if (expanded.contains(Capability.ADMIN_ACCESS)) {
            expanded.add(Capability.USER_ACCESS);
        }

        return expanded;
    }

    private static boolean matches(Set<Integer> cwes, Set<Integer> rule) {
        return !Collections.disjoint(cwes, rule);
    }
}
