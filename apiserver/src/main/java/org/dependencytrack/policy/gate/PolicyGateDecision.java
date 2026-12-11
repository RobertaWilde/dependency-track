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

import java.util.List;
import java.util.Objects;
import java.util.UUID;

/// The authoritative decision for one project after policy evaluation.
///
/// @since 5.3.0
@NullMarked
public record PolicyGateDecision(UUID projectUuid, List<PolicyGateBlock> blocks) {

    public PolicyGateDecision {
        Objects.requireNonNull(projectUuid, "projectUuid must not be null");
        blocks = List.copyOf(blocks);
    }

    /// Creates an allowed decision without blocking policy violations.
    ///
    /// @param projectUuid the evaluated project
    /// @return an allowed decision
    /// @since 5.3.0
    public static PolicyGateDecision allowed(final UUID projectUuid) {
        return new PolicyGateDecision(projectUuid, List.of());
    }

    /// Creates a blocked decision with the policy violations that enforce the block.
    ///
    /// @param projectUuid the evaluated project
    /// @param blocks      the identified blocking violations
    /// @return a blocked decision
    /// @throws IllegalArgumentException when no blocking violation is provided
    /// @since 5.3.0
    public static PolicyGateDecision blocked(final UUID projectUuid, final List<PolicyGateBlock> blocks) {
        if (blocks.isEmpty()) {
            throw new IllegalArgumentException("A blocked policy gate decision requires at least one block");
        }
        return new PolicyGateDecision(projectUuid, blocks);
    }

    /// @return `true` when configured `FAIL` policies require interception
    /// @since 5.3.0
    public boolean blocked() {
        return !blocks.isEmpty();
    }
}
