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

import org.dependencytrack.dex.api.failure.TerminalApplicationFailureException;
import org.dependencytrack.proto.internal.workflow.v1.EvalProjectPoliciesArg;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

class EnforceProjectPolicyGateActivityTest {

    private static final UUID PROJECT_UUID = UUID.fromString("11111111-1111-4111-8111-111111111111");

    @Test
    void shouldCompleteWhenGateAllowsProject() throws Exception {
        final var service = new PolicyGateService(_ -> List.of());
        final var activity = new EnforceProjectPolicyGateActivity(service);
        final var argument = EvalProjectPoliciesArg.newBuilder()
                .setProjectUuid(PROJECT_UUID.toString())
                .build();

        assertThat(activity.execute(null, argument)).isNull();
    }

    @Test
    void shouldTerminateWithPolicyIdentityWhenGateBlocksProject() {
        final var block = PolicyGateServiceTest.blockingBlock(
                UUID.fromString("33333333-3333-4333-8333-333333333333"), "Release blocker policy", "vulnerable");
        final var decision = PolicyGateDecision.blocked(PROJECT_UUID, List.of(block));
        final var service = new PolicyGateService(_ -> decision.blocks());
        final var activity = new EnforceProjectPolicyGateActivity(service);
        final var argument = EvalProjectPoliciesArg.newBuilder()
                .setProjectUuid(PROJECT_UUID.toString())
                .build();

        assertThatExceptionOfType(TerminalApplicationFailureException.class)
                .isThrownBy(() -> activity.execute(null, argument))
                .withMessageContaining("Policy gate blocked project " + PROJECT_UUID)
                .withMessageContaining("Release blocker policy")
                .withMessageContaining(block.policyUuid().toString())
                .withMessageContaining("PACKAGE_URL MATCHES")
                .withMessageContaining(block.conditionUuid().toString())
                .withMessageContaining("vulnerable:1.0.0")
                .withMessageContaining(block.violationUuid().toString());
    }

    @Test
    void shouldRejectMissingArgument() {
        final var activity = new EnforceProjectPolicyGateActivity(new PolicyGateService(_ -> List.of()));

        assertThatExceptionOfType(TerminalApplicationFailureException.class)
                .isThrownBy(() -> activity.execute(null, null))
                .withMessageContaining("No argument provided");
    }
}
