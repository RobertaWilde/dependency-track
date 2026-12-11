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

import org.dependencytrack.PersistenceCapableTest;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.Policy;
import org.dependencytrack.model.PolicyCondition;
import org.dependencytrack.model.PolicyViolation;
import org.dependencytrack.model.Project;
import org.dependencytrack.policy.cel.persistence.CelPolicyDao;
import org.junit.jupiter.api.Test;

import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.inJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

class PolicyGateDaoTest extends PersistenceCapableTest {

    @Test
    void shouldReturnOnlyActiveFailBlocksForRequestedProject() {
        final Project projectA = createProject("gate-project-a");
        final Project projectB = createProject("gate-project-b");

        final Component activeComponentA = createComponent(projectA, "active-a", "pkg:maven/example/active-a@1.0.0");
        final Component suppressedComponentA =
                createComponent(projectA, "suppressed-a", "pkg:maven/example/suppressed-a@1.0.0");
        final Component activeComponentB = createComponent(projectB, "active-b", "pkg:maven/example/active-b@1.0.0");
        final Component warnComponentB = createComponent(projectB, "warn-b", "pkg:maven/example/warn-b@1.0.0");

        final Policy failPolicyA = qm.createPolicy("Gate A FAIL", Policy.Operator.ANY, Policy.ViolationState.FAIL);
        final PolicyCondition failConditionA = qm.createPolicyCondition(
                failPolicyA,
                PolicyCondition.Subject.PACKAGE_URL,
                PolicyCondition.Operator.MATCHES,
                "pkg:maven/example/active-a*",
                PolicyViolation.Type.OPERATIONAL);

        final Policy suppressedPolicyA =
                qm.createPolicy("Gate A suppressed FAIL", Policy.Operator.ANY, Policy.ViolationState.FAIL);
        final PolicyCondition suppressedConditionA = qm.createPolicyCondition(
                suppressedPolicyA,
                PolicyCondition.Subject.PACKAGE_URL,
                PolicyCondition.Operator.MATCHES,
                "pkg:maven/example/suppressed-a*",
                PolicyViolation.Type.OPERATIONAL);

        final Policy failPolicyB = qm.createPolicy("Gate B FAIL", Policy.Operator.ANY, Policy.ViolationState.FAIL);
        final PolicyCondition failConditionB = qm.createPolicyCondition(
                failPolicyB,
                PolicyCondition.Subject.PACKAGE_URL,
                PolicyCondition.Operator.MATCHES,
                "pkg:maven/example/active-b*",
                PolicyViolation.Type.OPERATIONAL);

        final Policy warnPolicyB = qm.createPolicy("Gate B WARN", Policy.Operator.ANY, Policy.ViolationState.WARN);
        final PolicyCondition warnConditionB = qm.createPolicyCondition(
                warnPolicyB,
                PolicyCondition.Subject.PACKAGE_URL,
                PolicyCondition.Operator.MATCHES,
                "pkg:maven/example/warn-b*",
                PolicyViolation.Type.OPERATIONAL);

        final long activeViolationAId =
                createViolation(projectA, activeComponentA, failConditionA, "active A violation");
        final long suppressedViolationAId =
                createViolation(projectA, suppressedComponentA, suppressedConditionA, "suppressed A violation");
        createViolation(projectB, activeComponentB, failConditionB, "active B violation");
        createViolation(projectB, warnComponentB, warnConditionB, "warn B violation");

        suppressViolation(projectA, suppressedComponentA, suppressedViolationAId);

        final List<PolicyGateBlock> blocksA =
                withJdbiHandle(handle -> new PolicyGateDao(handle).findBlockingBlocks(projectA.getUuid()));
        final List<PolicyGateBlock> blocksB =
                withJdbiHandle(handle -> new PolicyGateDao(handle).findBlockingBlocks(projectB.getUuid()));

        assertThat(blocksA).hasSize(1).singleElement().satisfies(block -> {
            assertThat(block.policyUuid()).isEqualTo(failPolicyA.getUuid());
            assertThat(block.conditionUuid()).isEqualTo(failConditionA.getUuid());
            assertThat(block.componentUuid()).isEqualTo(activeComponentA.getUuid());
            assertThat(block.violationUuid()).isNotNull();
            assertThat(block.configuredState()).isEqualTo(Policy.ViolationState.FAIL);
            assertThat(block.componentName()).isEqualTo("active-a");
        });
        assertThat(blocksB).hasSize(1).singleElement().satisfies(block -> {
            assertThat(block.policyUuid()).isEqualTo(failPolicyB.getUuid());
            assertThat(block.conditionUuid()).isEqualTo(failConditionB.getUuid());
            assertThat(block.componentUuid()).isEqualTo(activeComponentB.getUuid());
            assertThat(block.configuredState()).isEqualTo(Policy.ViolationState.FAIL);
            assertThat(block.componentName()).isEqualTo("active-b");
        });
    }

    @Test
    void shouldReturnEmptyForUnknownProject() {
        final List<PolicyGateBlock> blocks =
                withJdbiHandle(handle -> new PolicyGateDao(handle).findBlockingBlocks(UUID.randomUUID()));

        assertThat(blocks).isEmpty();
    }

    private Project createProject(final String name) {
        final var project = new Project();
        project.setName(name);
        project.setVersion("1.0.0");
        qm.persist(project);
        return project;
    }

    private Component createComponent(final Project project, final String name, final String purl) {
        final var component = new Component();
        component.setProject(project);
        component.setGroup("example");
        component.setName(name);
        component.setVersion("1.0.0");
        component.setPurl(purl);
        qm.persist(component);
        return component;
    }

    private long createViolation(
            final Project project, final Component component, final PolicyCondition condition, final String text) {
        final var violation = new PolicyViolation();
        violation.setType(PolicyViolation.Type.OPERATIONAL);
        violation.setPolicyCondition(condition);
        violation.setTimestamp(new Date());
        violation.setText(text);

        final Set<Long> createdIds = inJdbiTransaction(handle -> new CelPolicyDao(handle)
                .reconcileViolations(project.getId(), Map.of(component.getId(), List.of(violation))));
        assertThat(createdIds).hasSize(1);
        return createdIds.iterator().next();
    }

    private void suppressViolation(final Project project, final Component component, final long violationId) {
        useJdbiTransaction(handle -> handle.createUpdate("""
                        INSERT INTO "VIOLATIONANALYSIS" (
                            "STATE"
                          , "COMPONENT_ID"
                          , "POLICYVIOLATION_ID"
                          , "PROJECT_ID"
                          , "SUPPRESSED"
                        )
                        VALUES (
                            'APPROVED'
                          , :componentId
                          , :violationId
                          , :projectId
                          , TRUE
                        )
                        """)
                .bind("componentId", component.getId())
                .bind("violationId", violationId)
                .bind("projectId", project.getId())
                .execute());
    }
}
