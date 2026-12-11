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
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.util.UUID;

/// One active `FAIL` policy violation that caused a policy gate to block.
///
/// All identifiers and configuration values are loaded from server-managed tables.
/// Callers cannot supply or override these values through the gate API.
///
/// @since 5.3.0
@NullMarked
public record PolicyGateBlock(
        UUID violationUuid,
        UUID policyUuid,
        String policyName,
        Policy.ViolationState configuredState,
        UUID conditionUuid,
        String conditionSubject,
        String conditionOperator,
        String conditionValue,
        UUID componentUuid,
        @Nullable String componentGroup,
        String componentName,
        @Nullable String componentVersion,
        @Nullable String purl,
        @Nullable String message) {}
