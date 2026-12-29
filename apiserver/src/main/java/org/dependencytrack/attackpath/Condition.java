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

/// Something that must also be true for a chain to work, and that cannot be checked from the data.
///
/// @since 5.3.0
public enum Condition {
    /// The CVSS vector of a step says that exploiting it depends on conditions beyond
    /// the attacker's control, such as a specific configuration or use of the component.
    SPECIFIC_CONDITIONS,
    /// The component of a step is an optional dependency.
    OPTIONAL_DEPENDENCY
}
