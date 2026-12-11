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

import org.dependencytrack.model.Policy;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class PolicyGateServiceTest {

    private static final UUID PROJECT_A = UUID.fromString("11111111-1111-4111-8111-111111111111");
    private static final UUID PROJECT_B = UUID.fromString("22222222-2222-4222-8222-222222222222");
    private static final UUID POLICY_A = UUID.fromString("33333333-3333-4333-8333-333333333333");
    private static final UUID POLICY_B = UUID.fromString("44444444-4444-4444-8444-444444444444");

    @Test
    void shouldAllowProjectWhenSourceHasNoBlockingBlocks() {
        final var service = new PolicyGateService(_ -> List.of());

        final var decision = service.evaluate(PROJECT_A);

        assertThat(decision.projectUuid()).isEqualTo(PROJECT_A);
        assertThat(decision.blocked()).isFalse();
        assertThat(decision.blocks()).isEmpty();
    }

    @Test
    void shouldKeepBlocksScopedToRequestedProject() {
        final var blockA = blockingBlock(POLICY_A, "Project A Fail Policy", "bad-a");
        final var blockB = blockingBlock(POLICY_B, "Project B Fail Policy", "bad-b");
        final var blocksByProject = Map.of(PROJECT_A, List.of(blockA), PROJECT_B, List.of(blockB));
        final var service = new PolicyGateService(blocksByProject::get);

        final var decisionA = service.evaluate(PROJECT_A);
        final var decisionB = service.evaluate(PROJECT_B);

        assertThat(decisionA.blocked()).isTrue();
        assertThat(decisionA.blocks()).singleElement().satisfies(block -> {
            assertThat(block.policyUuid()).isEqualTo(POLICY_A);
            assertThat(block.policyName()).isEqualTo("Project A Fail Policy");
            assertThat(block.componentName()).isEqualTo("bad-a");
        });
        assertThat(decisionB.blocks()).singleElement().satisfies(block -> {
            assertThat(block.policyUuid()).isEqualTo(POLICY_B);
            assertThat(block.policyName()).isEqualTo("Project B Fail Policy");
            assertThat(block.componentName()).isEqualTo("bad-b");
        });
    }

    @Test
    void shouldNotAcceptClientSuppliedPolicyDecisions() {
        final var blockA = blockingBlock(POLICY_A, "Project A Fail Policy", "bad-a");
        final var service = new PolicyGateService(_ -> List.of(blockA));

        final var decision = service.evaluate(PROJECT_A);

        assertThat(decision.blocks())
                .singleElement()
                .extracting(PolicyGateBlock::configuredState)
                .isEqualTo(Policy.ViolationState.FAIL);
    }

    @Test
    void shouldRejectBlockedDecisionWithoutBlocks() {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> PolicyGateDecision.blocked(PROJECT_A, List.of()))
                .withMessageContaining("at least one block");
    }

    static PolicyGateBlock blockingBlock(final UUID policyUuid, final String policyName, final String componentName) {
        return new PolicyGateBlock(
                UUID.randomUUID(),
                policyUuid,
                policyName,
                Policy.ViolationState.FAIL,
                UUID.randomUUID(),
                "PACKAGE_URL",
                "MATCHES",
                "pkg:maven/example/*",
                UUID.randomUUID(),
                "example",
                componentName,
                "1.0.0",
                "pkg:maven/example/%s@1.0.0".formatted(componentName),
                "Component matches the blocked package pattern");
    }
}
