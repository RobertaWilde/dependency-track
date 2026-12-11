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

import org.dependencytrack.dex.api.Activity;
import org.dependencytrack.dex.api.ActivityContext;
import org.dependencytrack.dex.api.ActivitySpec;
import org.dependencytrack.dex.api.failure.TerminalApplicationFailureException;
import org.dependencytrack.proto.internal.workflow.v1.EvalProjectPoliciesArg;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.UUID;

import static java.util.Objects.requireNonNull;
import static org.dependencytrack.common.MdcKeys.MDC_PROJECT_UUID;
import static org.slf4j.MDC.putCloseable;

/// Enforces the configured `FAIL` action after project policies have been evaluated.
///
/// This activity runs after policy violations and metrics have been persisted.
/// A blocked decision terminates the project analysis workflow so CI and event
/// consumers observe the interception instead of only receiving a notification.
///
/// @since 5.3.0
@NullMarked
@ActivitySpec(name = "enforce-project-policy-gate", defaultTaskQueue = "policy-evaluations")
public final class EnforceProjectPolicyGateActivity implements Activity<EvalProjectPoliciesArg, Void> {

    private static final Logger LOGGER = LoggerFactory.getLogger(EnforceProjectPolicyGateActivity.class);

    private final PolicyGateService policyGate;

    /// Creates the enforcement activity.
    ///
    /// @param policyGate the project policy gate
    /// @since 5.3.0
    public EnforceProjectPolicyGateActivity(final PolicyGateService policyGate) {
        this.policyGate = requireNonNull(policyGate, "policyGate must not be null");
    }

    @Override
    public @Nullable Void execute(final ActivityContext ctx, final @Nullable EvalProjectPoliciesArg argument) {
        if (argument == null) {
            throw new TerminalApplicationFailureException("No argument provided");
        }

        final UUID projectUuid = UUID.fromString(argument.getProjectUuid());
        try (var _ = putCloseable(MDC_PROJECT_UUID, projectUuid.toString())) {
            final PolicyGateDecision decision = policyGate.evaluate(projectUuid);
            if (decision.blocked()) {
                final String message = PolicyGateMessages.formatBlocked(decision);
                LOGGER.warn(
                        "Policy gate blocked project {} with {} active FAIL policy violation(s)",
                        projectUuid,
                        decision.blocks().size());
                throw new TerminalApplicationFailureException(message);
            }

            LOGGER.debug("Policy gate allowed project {}", projectUuid);
        }

        return null;
    }
}
