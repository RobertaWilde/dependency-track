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
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class PolicyGateMessagesTest {

    @Test
    void shouldIdentifyEveryPolicyAndMatchedConditionInBlockReport() {
        final var projectUuid = UUID.fromString("11111111-1111-4111-8111-111111111111");
        final var violationUuid = UUID.fromString("55555555-5555-4555-8555-555555555555");
        final var policyUuid = UUID.fromString("33333333-3333-4333-8333-333333333333");
        final var conditionUuid = UUID.fromString("66666666-6666-4666-8666-666666666666");
        final var componentUuid = UUID.fromString("77777777-7777-4777-8777-777777777777");
        final var block = new PolicyGateBlock(
                violationUuid,
                policyUuid,
                "Critical dependency policy",
                Policy.ViolationState.FAIL,
                conditionUuid,
                "PACKAGE_URL",
                "MATCHES",
                "pkg:maven/com.example/vulnerable",
                componentUuid,
                "com.example",
                "vulnerable",
                "2.3.4",
                "pkg:maven/com.example/vulnerable@2.3.4",
                "Known blocked version");
        final var decision = PolicyGateDecision.blocked(projectUuid, List.of(block));

        final var report = PolicyGateMessages.formatBlocked(decision);

        assertThat(report)
                .contains(projectUuid.toString())
                .contains("Critical dependency policy")
                .contains(policyUuid.toString())
                .contains("FAIL")
                .contains("PACKAGE_URL MATCHES")
                .contains("pkg:maven/com.example/vulnerable")
                .contains(conditionUuid.toString())
                .contains("com.example:vulnerable:2.3.4")
                .contains(componentUuid.toString())
                .contains(violationUuid.toString())
                .contains("Known blocked version");
    }
}
