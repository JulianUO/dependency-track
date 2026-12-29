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
import org.jspecify.annotations.Nullable;

import java.util.Set;
import java.util.UUID;

/// A finding, reduced to what the analysis needs.
///
/// @param vulnerabilityKey Identifies the vulnerability across sources, so that
///                         e.g. a GHSA and its CVE alias are not chained with each other.
/// @since 5.3.0
public record ProjectFinding(
        UUID componentUuid,
        String componentName,
        @Nullable String componentVersion,
        UUID vulnerabilityUuid,
        String source,
        String vulnId,
        String vulnerabilityKey,
        Severity severity,
        Set<Integer> cwes,
        @Nullable String cvssVector,
        @Nullable Double epssScore,
        boolean kev,
        boolean optionalDependency) {}
