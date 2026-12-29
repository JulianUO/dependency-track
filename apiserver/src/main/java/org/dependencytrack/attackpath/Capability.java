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

/// Something an attacker can hold, that a vulnerability may require or grant.
///
/// @since 5.3.0
public enum Capability {
    /// Reach systems that are only exposed to the internal or adjacent network.
    INTERNAL_NETWORK,
    /// Act as an authenticated user with low privileges.
    USER_ACCESS,
    /// Act as a privileged user of the application.
    ADMIN_ACCESS,
    /// Run code on the host of the application.
    CODE_EXECUTION
}
