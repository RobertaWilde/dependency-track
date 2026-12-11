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

/// Formats policy gate decisions for workflow failures and operator logs.
///
/// @since 5.3.0
@NullMarked
public final class PolicyGateMessages {

    private PolicyGateMessages() {}

    /// Formats every blocking policy and matched condition in a decision.
    ///
    /// @param decision the blocked gate decision
    /// @return a human-readable interception report
    /// @since 5.3.0
    public static String formatBlocked(final PolicyGateDecision decision) {
        final var blocks = decision.blocks();
        final var message = new StringBuilder();
        message.append("Policy gate blocked project ")
                .append(decision.projectUuid())
                .append(" because ")
                .append(blocks.size())
                .append(" configured FAIL policy violation(s) remain active:");

        for (int index = 0; index < blocks.size(); index++) {
            final PolicyGateBlock block = blocks.get(index);
            message.append('\n')
                    .append(index + 1)
                    .append(". Policy \"")
                    .append(block.policyName())
                    .append("\" (policy UUID: ")
                    .append(block.policyUuid())
                    .append("; state: ")
                    .append(block.configuredState())
                    .append(") matched condition ")
                    .append(block.conditionSubject())
                    .append(' ')
                    .append(block.conditionOperator())
                    .append(' ')
                    .append(quote(block.conditionValue()))
                    .append(" (condition UUID: ")
                    .append(block.conditionUuid())
                    .append(") on component ")
                    .append(componentCoordinates(block))
                    .append(" (component UUID: ")
                    .append(block.componentUuid())
                    .append("; violation UUID: ")
                    .append(block.violationUuid())
                    .append(')');
            if (block.message() != null && !block.message().isBlank()) {
                message.append(": ").append(block.message());
            }
        }

        return message.toString();
    }

    private static String componentCoordinates(final PolicyGateBlock block) {
        final var coordinates = new StringBuilder();
        if (block.componentGroup() != null && !block.componentGroup().isBlank()) {
            coordinates.append(block.componentGroup()).append(':');
        }
        coordinates.append(block.componentName());
        if (block.componentVersion() != null && !block.componentVersion().isBlank()) {
            coordinates.append(':').append(block.componentVersion());
        }
        if (block.purl() != null && !block.purl().isBlank()) {
            coordinates.append(" [purl=").append(block.purl()).append(']');
        }
        return coordinates.toString();
    }

    private static String quote(final String value) {
        return "\"".concat(value.replace("\\", "\\\\").replace("\"", "\\\"")).concat("\"");
    }
}
