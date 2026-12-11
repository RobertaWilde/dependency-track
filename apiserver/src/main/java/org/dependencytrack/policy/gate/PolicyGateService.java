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
package org.dependencytrack.policy.gate;

import org.jspecify.annotations.NullMarked;

import java.util.UUID;

import static java.util.Objects.requireNonNull;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

/// Evaluates the configured enforcement state of active project policy violations.
///
/// The service never accepts a client-supplied policy decision. It reads policy
/// configuration and violation state from the database and scopes every query
/// to the requested project.
///
/// @since 5.3.0
@NullMarked
public final class PolicyGateService {

    private final PolicyGateBlockSource blockSource;

    /// Creates the service with its JDBI-backed source.
    ///
    /// @since 5.3.0
    public PolicyGateService() {
        this(projectUuid -> withJdbiHandle(handle -> new PolicyGateDao(handle).findBlockingBlocks(projectUuid)));
    }

    /// Creates the service with a custom block source.
    ///
    /// @param blockSource the source of project-scoped blocking violations
    /// @since 5.3.0
    PolicyGateService(final PolicyGateBlockSource blockSource) {
        this.blockSource = requireNonNull(blockSource, "blockSource must not be null");
    }

    /// Evaluates the policy gate for a project.
    ///
    /// @param projectUuid the project UUID
    /// @return the gate decision with every blocking policy identified
    /// @since 5.3.0
    public PolicyGateDecision evaluate(final UUID projectUuid) {
        requireNonNull(projectUuid, "projectUuid must not be null");
        return new PolicyGateDecision(projectUuid, blockSource.findBlockingBlocks(projectUuid));
    }
}
