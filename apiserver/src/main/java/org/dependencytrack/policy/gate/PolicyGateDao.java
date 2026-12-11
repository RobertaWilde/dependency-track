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
import org.dependencytrack.persistence.jdbi.ProjectDao;
import org.jdbi.v3.core.Handle;
import org.jspecify.annotations.NullMarked;

import java.util.List;
import java.util.Objects;
import java.util.UUID;

/// JDBI queries for the policy enforcement gate.
///
/// @since 5.3.0
@NullMarked
public final class PolicyGateDao {

    private static final String BLOCKING_STATE = Policy.ViolationState.FAIL.name();

    private static final String FIND_BLOCKING_BLOCKS_SQL = """
            SELECT pv."UUID" AS violation_uuid
                 , p."UUID" AS policy_uuid
                 , p."NAME" AS policy_name
                 , p."VIOLATIONSTATE" AS policy_violation_state
                 , pc."UUID" AS condition_uuid
                 , pc."SUBJECT" AS condition_subject
                 , pc."OPERATOR" AS condition_operator
                 , pc."VALUE" AS condition_value
                 , c."UUID" AS component_uuid
                 , c."GROUP" AS component_group
                 , c."NAME" AS component_name
                 , c."VERSION" AS component_version
                 , c."PURL" AS purl
                 , pv."TEXT" AS message
              FROM "POLICYVIOLATION" AS pv
             INNER JOIN "POLICYCONDITION" AS pc
                ON pc."ID" = pv."POLICYCONDITION_ID"
             INNER JOIN "POLICY" AS p
                ON p."ID" = pc."POLICY_ID"
             INNER JOIN "COMPONENT" AS c
                ON c."ID" = pv."COMPONENT_ID"
             WHERE pv."PROJECT_ID" = :projectId
               AND p."VIOLATIONSTATE" = :blockingState
               AND NOT EXISTS (
                     SELECT 1
                       FROM "VIOLATIONANALYSIS" AS va
                      WHERE va."POLICYVIOLATION_ID" = pv."ID"
                        AND va."SUPPRESSED" = TRUE
                   )
             ORDER BY p."ID"
                    , pc."ID"
                    , c."ID"
                    , pv."ID"
            """;

    private final Handle handle;

    /// Creates a DAO bound to an open JDBI handle.
    ///
    /// @param handle the JDBI handle
    /// @since 5.3.0
    public PolicyGateDao(final Handle handle) {
        this.handle = Objects.requireNonNull(handle, "handle must not be null");
    }

    /// Finds active `FAIL` policy violations for a project.
    ///
    /// @param projectUuid the project UUID
    /// @return the blocking violations with policy and component identity
    /// @since 5.3.0
    public List<PolicyGateBlock> findBlockingBlocks(final UUID projectUuid) {
        final Long projectId = handle.attach(ProjectDao.class).getProjectId(projectUuid);
        if (projectId == null) {
            return List.of();
        }

        return handle.createQuery(FIND_BLOCKING_BLOCKS_SQL)
                .bind("projectId", projectId)
                .bind("blockingState", BLOCKING_STATE)
                .map((rs, _) -> new PolicyGateBlock(
                        Objects.requireNonNull(rs.getObject("violation_uuid", UUID.class), "violation_uuid"),
                        Objects.requireNonNull(rs.getObject("policy_uuid", UUID.class), "policy_uuid"),
                        Objects.requireNonNull(rs.getString("policy_name"), "policy_name"),
                        Policy.ViolationState.valueOf(Objects.requireNonNull(
                                rs.getString("policy_violation_state"), "policy_violation_state")),
                        Objects.requireNonNull(rs.getObject("condition_uuid", UUID.class), "condition_uuid"),
                        Objects.requireNonNull(rs.getString("condition_subject"), "condition_subject"),
                        Objects.requireNonNull(rs.getString("condition_operator"), "condition_operator"),
                        Objects.requireNonNull(rs.getString("condition_value"), "condition_value"),
                        Objects.requireNonNull(rs.getObject("component_uuid", UUID.class), "component_uuid"),
                        rs.getString("component_group"),
                        Objects.requireNonNull(rs.getString("component_name"), "component_name"),
                        rs.getString("component_version"),
                        rs.getString("purl"),
                        rs.getString("message")))
                .list();
    }
}
