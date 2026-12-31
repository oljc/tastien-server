package com.tastien.session;

import static com.tastien.session.Access.require;
import static com.tastien.web.ApiError.*;
import static com.tastien.web.ApiResponse.ok;
import static org.jooq.impl.DSL.*;

import com.tastien.web.*;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.time.OffsetDateTime;
import java.util.*;
import org.jooq.Condition;
import org.jooq.DSLContext;
import org.jooq.Field;
import org.jspecify.annotations.Nullable;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/admin")
@Transactional
class DirectoryController {
    private final SessionService sessions;
    private final DSLContext db;
    private final OperationLog log;

    DirectoryController(SessionService sessions, DSLContext db, OperationLog log) {
        this.sessions = sessions;
        this.db = db;
        this.log = log;
    }

    private static final Field<UUID> ORGANIZATION_ID = field(name("o", "id"), UUID.class);
    private static final Field<UUID> MEMBER_ORG = field(name("m", "organization_id"), UUID.class);

    record Organization(
            UUID id,
            String code,
            String name,
            String type,
            @Nullable String icon,
            @Nullable UUID parentId,
            boolean enabled,
            long version) {}

    record OrganizationCreateRequest(
            @NotBlank @Size(max = 80) String code,
            @NotBlank @Size(max = 120) String name,
            @Nullable @Size(max = 80) String icon,
            @NotNull UUID parentId) {}

    record OrganizationEditRequest(
            @Positive long version,
            @NotBlank @Size(max = 120) String name,
            @Nullable @Size(max = 80) String icon,
            @Nullable UUID parentId,
            @NotNull Boolean enabled) {}

    record Relation(
            UUID id,
            String type,
            UUID sourceId,
            UUID targetId,
            OffsetDateTime validFrom,
            OffsetDateTime validUntil,
            long version) {}

    record RelationCreateRequest(
            @NotBlank String type, @NotNull UUID sourceId, @NotNull UUID targetId) {}

    record VersionRequest(@Positive long version) {}

    record Employee(
            UUID id, String employeeNo, String name, String status, long version, UUID accountId) {}

    record EmployeeCreateRequest(
            @NotBlank @Size(max = 64) String employeeNo,
            @NotBlank @Size(max = 100) String name,
            UUID accountId,
            @NotNull UUID orgId) {}

    record EmployeeEditRequest(
            @Positive long version,
            @NotBlank @Size(max = 100) String name,
            @NotNull @Pattern(regexp = "active|left") String status) {}

    record Position(
            UUID id,
            UUID orgId,
            String code,
            String name,
            boolean enabled,
            long version,
            @Nullable UUID suggestedRoleId) {}

    record PositionCreateRequest(
            @NotNull UUID orgId,
            @NotBlank @Size(max = 64) String code,
            @NotBlank @Size(max = 100) String name,
            @Nullable UUID suggestedRoleId) {}

    record PositionEditRequest(
            @Positive long version,
            @NotBlank @Size(max = 100) String name,
            @NotNull Boolean enabled,
            @Nullable UUID suggestedRoleId) {}

    record Membership(
            UUID id,
            UUID accountId,
            UUID orgId,
            OffsetDateTime validFrom,
            OffsetDateTime validUntil,
            OffsetDateTime revokedAt,
            long version) {}

    record MembershipCreateRequest(
            @NotNull UUID accountId,
            @NotNull UUID orgId,
            OffsetDateTime validFrom,
            OffsetDateTime validUntil,
            @NotNull List<UUID> positionIds) {}

    record MembershipEditRequest(
            @Positive long version,
            OffsetDateTime validUntil,
            @NotNull Boolean revoked,
            @NotNull List<UUID> positionIds) {}

    record MembershipRolesRequest(
            @Positive long version,
            @NotNull @Size(max = 50) List<UUID> roleIds,
            @NotNull Boolean confirmed) {}

    record TransferRequest(
            @NotNull UUID membershipId,
            @Positive long version,
            @NotNull UUID orgId,
            @NotNull List<UUID> positionIds) {}

    private Condition scope(SessionIdentity actor, String permission, Field<UUID> org) {
        return sessions.resources()
                .scope(actor.accountId(), actor.identityId(), actor.roleId(), permission, org);
    }

    private void authorize(SessionIdentity actor, String permission, UUID org) {
        require(
                sessions.resources()
                        .allows(
                                actor.accountId(),
                                actor.identityId(),
                                actor.roleId(),
                                permission,
                                org),
                ACCESS_DENIED);
    }

    @GetMapping("/organizations")
    ApiResponse<List<Organization>> organizations(
            @RequestParam(required = false) UUID parentId,
            @RequestParam(required = false) String type,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) Boolean enabled) {
        var actor = sessions.management("iam:organization:view", false);
        var filter = scope(actor, "iam:organization:view", ORGANIZATION_ID);
        if (parentId != null) filter = filter.and(condition("o.parent_id=?", parentId));
        if (type != null) filter = filter.and(condition("o.type=?", type));
        if (keyword != null)
            filter = filter.and(condition("strpos(lower(o.name),lower(?))>0", keyword));
        if (enabled != null) filter = filter.and(condition("o.enabled=?", enabled));
        return ok(
                db.fetch(
                                """
                                select o.id,o.code,o.name,o.type,o.icon,o.parent_id,o.enabled,o.version from iam.organization o
                                where {0} order by o.name,o.id
                                """,
                                filter)
                        .into(Organization.class));
    }

    @GetMapping("/organizations/{id}")
    ApiResponse<Organization> organization(@PathVariable UUID id) {
        var actor = sessions.management("iam:organization:view", false);
        authorize(actor, "iam:organization:view", id);
        return ok(org(id));
    }

    @PostMapping("/organizations")
    ApiResponse<Organization> createOrganization(
            @Valid @RequestBody OrganizationCreateRequest body) {
        var actor = sessions.management("iam:organization:edit", true);
        PlatformMenus.validateIcon(body.icon());
        authorize(actor, "iam:organization:edit", body.parentId());
        require(org(body.parentId()).enabled(), VALIDATION_FAILED);
        var id =
                db.fetchOptional(
                                """
                                insert into iam.organization(code,name,type,icon,parent_id) values(?,?,'DEPARTMENT',?,?) on conflict do nothing returning id
                                """,
                                body.code(),
                                body.name(),
                                body.icon(),
                                body.parentId())
                        .orElseThrow(() -> new ApiFailure(RESOURCE_CONFLICT))
                        .get(0, UUID.class);
        sessions.resources().changed();
        log.write(
                actor,
                "organization.create",
                "organization",
                id,
                id,
                body.parentId(),
                null,
                Map.of("name", body.name()));
        return ok(org(id));
    }

    @PostMapping("/organizations/{id}/change-preview")
    ApiResponse<Long> previewOrganization(
            @PathVariable UUID id, @Valid @RequestBody OrganizationEditRequest body) {
        var actor = sessions.management("iam:organization:edit", false);
        authorize(actor, "iam:organization:edit", id);
        if (body.parentId() != null) authorize(actor, "iam:organization:edit", body.parentId());
        require(org(id).version() == body.version(), RESOURCE_CONFLICT);
        return ok(
                db.fetchSingle(
                                """
                                with recursive nodes(id) as (select ?::uuid union
                                    select o.id from iam.organization o join nodes n on o.parent_id=n.id)
                                select count(*) from iam.membership m join nodes n on m.organization_id=n.id
                                    where m.revoked_at is null and m.valid_from<=now() and (m.valid_until is null or m.valid_until>now())
                                """,
                                id)
                        .get(0, long.class));
    }

    @PatchMapping("/organizations/{id}")
    ApiResponse<Organization> editOrganization(
            @PathVariable UUID id, @Valid @RequestBody OrganizationEditRequest body) {
        var actor = sessions.management("iam:organization:edit", true);
        authorize(actor, "iam:organization:edit", id);
        PlatformMenus.validateIcon(body.icon());
        var before = org(id);
        require(before.version() == body.version(), RESOURCE_CONFLICT);
        if (!Objects.equals(before.parentId(), body.parentId())) {
            authorize(actor, "iam:organization:edit", body.parentId());
            require(
                    !before.type().equals("HQ")
                            && (body.parentId() == null || org(body.parentId()).enabled()),
                    VALIDATION_FAILED);
            require(
                    !db.fetchSingle(
                                    """
                                    with recursive parents(id,parent_id) as (select id,parent_id from iam.organization where id=?
                                        union select o.id,o.parent_id from iam.organization o join parents p on o.id=p.parent_id)
                                    select exists(select from parents where id=?)
                                    """,
                                    body.parentId(),
                                    id)
                            .get(0, boolean.class),
                    VALIDATION_FAILED);
        }
        if (!body.enabled()) {
            require(
                    !db.fetchSingle(
                                    """
                                    select exists(select from iam.organization where parent_id=? and enabled)
                                       or exists(select from iam.membership where organization_id=? and revoked_at is null
                                           and (valid_until is null or valid_until>clock_timestamp()))
                                       or exists(select from iam.organization_relation where (source_id=? or target_id=?)
                                           and (valid_until is null or valid_until>clock_timestamp()))
                                    """,
                                    id,
                                    id,
                                    id,
                                    id)
                            .get(0, boolean.class),
                    RESOURCE_CONFLICT);
        }
        db.execute(
                "update iam.organization set name=?,icon=?,parent_id=?,enabled=?,version=version+1,updated_at=now() where id=?",
                body.name(),
                body.icon(),
                body.parentId(),
                body.enabled(),
                id);
        sessions.resources().changed();
        log.write(
                actor,
                "organization.edit",
                "organization",
                id,
                id,
                body.parentId(),
                Map.of("name", before.name(), "enabled", before.enabled()),
                Map.of("name", body.name(), "enabled", body.enabled()));
        return ok(org(id));
    }

    @GetMapping("/organization-relations")
    ApiResponse<List<Relation>> organizationRelations() {
        var actor = sessions.management("iam:organization:view", false);
        return ok(
                db.fetch(
                                """
                                select id,type,source_id,target_id,valid_from,valid_until,version from iam.organization_relation
                                where ({0}) and ({1}) order by valid_from desc,id
                                """,
                                scope(
                                        actor,
                                        "iam:organization:view",
                                        field(name("source_id"), UUID.class)),
                                scope(
                                        actor,
                                        "iam:organization:view",
                                        field(name("target_id"), UUID.class)))
                        .into(Relation.class));
    }

    @PostMapping("/organization-relations")
    ApiResponse<Relation> createOrganizationRelation(
            @Valid @RequestBody RelationCreateRequest body) {
        var actor = sessions.management("iam:organization:edit", true);
        authorize(actor, "iam:organization:edit", body.sourceId());
        authorize(actor, "iam:organization:edit", body.targetId());
        var source = org(body.sourceId());
        var target = org(body.targetId());
        boolean validSource =
                switch (body.type()) {
                    case "operates" -> Set.of("HQ", "FRANCHISE").contains(source.type());
                    case "manages", "food_safety" ->
                            Set.of("HQ", "REGION", "PROVINCE", "CITY").contains(source.type());
                    case "supplies" -> Set.of("FACTORY", "WAREHOUSE").contains(source.type());
                    default -> false;
                };
        require(
                source.enabled()
                        && target.enabled()
                        && validSource
                        && target.type().equals("STORE"),
                VALIDATION_FAILED);
        require(
                !db.fetchSingle(
                                """
                                select exists(select from iam.organization_relation where type=? and target_id=?
                                    and (source_id=? or type in ('operates','manages'))
                                    and (valid_until is null or valid_until>clock_timestamp()))
                                """,
                                body.type(),
                                target.id(),
                                source.id())
                        .get(0, boolean.class),
                RESOURCE_CONFLICT);
        var relation =
                db.fetchSingle(
                                """
                                insert into iam.organization_relation(type,source_id,target_id,valid_from)
                                values(?,?,?,clock_timestamp()) returning id,type,source_id,target_id,valid_from,valid_until,version
                                """,
                                body.type(),
                                source.id(),
                                target.id())
                        .into(Relation.class);
        sessions.resources().changed();
        log.write(
                actor,
                "organization.relate",
                "relation",
                relation.id(),
                source.id(),
                target.id(),
                null,
                Map.of("type", body.type()));
        return ok(relation);
    }

    @PatchMapping("/organization-relations/{id}")
    ApiResponse<Relation> endOrganizationRelation(
            @PathVariable UUID id, @Valid @RequestBody VersionRequest body) {
        var actor = sessions.management("iam:organization:edit", true);
        var before =
                db.fetchOptional(
                                """
                                select id,type,source_id,target_id,valid_from,valid_until,version from iam.organization_relation where id=?
                                """,
                                id)
                        .map(row -> row.into(Relation.class))
                        .orElseThrow(() -> new ApiFailure(NOT_FOUND));
        authorize(actor, "iam:organization:edit", before.sourceId());
        authorize(actor, "iam:organization:edit", before.targetId());
        var ended =
                db.fetchOptional(
                                """
                                update iam.organization_relation set valid_until=clock_timestamp(),version=version+1
                                where id=? and version=? and valid_until is null
                                returning id,type,source_id,target_id,valid_from,valid_until,version
                                """,
                                id,
                                body.version())
                        .map(row -> row.into(Relation.class))
                        .orElseThrow(() -> new ApiFailure(RESOURCE_CONFLICT));
        sessions.resources().changed();
        log.write(
                actor,
                "organization.end",
                "relation",
                id,
                before.sourceId(),
                before.targetId(),
                null,
                Map.of("validUntil", ended.validUntil()));
        return ok(ended);
    }

    @GetMapping("/employees")
    ApiResponse<List<Employee>> employees(@RequestParam(required = false) UUID orgId) {
        var actor = sessions.management("iam:employee:view", false);
        Condition filter = personScope(actor, "iam:employee:view", orgId);
        return ok(
                db.fetch(
                                """
                                select e.id,e.employee_no,e.name,e.status,e.version,
                                    (select a.id from iam.account a where a.employee_id=e.id and a.status<>'closed') as account_id
                                from iam.employee e where {0} order by e.employee_no
                                """,
                                filter)
                        .into(Employee.class));
    }

    @GetMapping("/employees/{id}")
    ApiResponse<Employee> employee(@PathVariable UUID id) {
        return ok(
                employee(
                        id,
                        personScope(
                                sessions.management("iam:employee:view", false),
                                "iam:employee:view",
                                null)));
    }

    @PostMapping("/employees")
    ApiResponse<Employee> createEmployee(@Valid @RequestBody EmployeeCreateRequest body) {
        var actor = sessions.management("iam:employee:edit", true);
        authorize(actor, "iam:employee:edit", body.orgId());
        if (body.accountId() == null) authorize(actor, "iam:employee:edit", null);
        else
            require(
                    db.fetchSingle(
                                    """
                                    select exists(select from iam.membership where account_id=? and organization_id=? and revoked_at is null)
                                    """,
                                    body.accountId(),
                                    body.orgId())
                            .get(0, boolean.class),
                    ACCESS_DENIED);
        UUID id =
                db.fetchOptional(
                                "insert into iam.employee(employee_no,name) values(?,?) on conflict do nothing returning id",
                                body.employeeNo(),
                                body.name())
                        .orElseThrow(() -> new ApiFailure(RESOURCE_CONFLICT))
                        .get(0, UUID.class);
        if (body.accountId() != null)
            require(
                    db.execute(
                                    """
                                    update iam.account set employee_id=?,version=version+1,updated_at=now()
                                    where id=? and employee_id is null and status<>'closed'
                                    """,
                                    id,
                                    body.accountId())
                            == 1,
                    RESOURCE_CONFLICT);
        log.write(
                actor,
                "employee.create",
                "employee",
                id,
                body.orgId(),
                null,
                null,
                Map.of("employeeNo", body.employeeNo()));
        return ok(employee(id, trueCondition()));
    }

    @PatchMapping("/employees/{id}")
    ApiResponse<Employee> editEmployee(
            @PathVariable UUID id, @Valid @RequestBody EmployeeEditRequest body) {
        var actor = sessions.management("iam:employee:edit", true);
        // The record is shared across that employee's organizations. Organization delegates edit
        // their own memberships.
        authorize(actor, "iam:employee:edit", null);
        var before = employee(id, trueCondition());
        require(
                db.execute(
                                """
                                update iam.employee set name=?,status=?,version=version+1,updated_at=now() where id=? and version=?
                                """,
                                body.name(),
                                body.status(),
                                id,
                                body.version())
                        == 1,
                RESOURCE_CONFLICT);
        log.write(
                actor,
                "employee.edit",
                "employee",
                id,
                null,
                null,
                Map.of("status", before.status()),
                Map.of("status", body.status()));
        return ok(employee(id, trueCondition()));
    }

    private Condition personScope(SessionIdentity actor, String permission, UUID orgId) {
        var global =
                sessions.resources()
                        .allows(
                                actor.accountId(),
                                actor.identityId(),
                                actor.roleId(),
                                permission,
                                null);
        if (global && orgId == null) return trueCondition();
        var scoped = scope(actor, permission, MEMBER_ORG);
        if (orgId != null) scoped = scoped.and(MEMBER_ORG.eq(orgId));
        return condition(
                """
                exists(select from iam.account a join iam.membership m on m.account_id=a.id
                    where a.employee_id=e.id and a.status<>'closed' and m.revoked_at is null and m.valid_from<=now()
                    and (m.valid_until is null or m.valid_until>now()) and {0})
                """,
                scoped);
    }

    private Employee employee(UUID id, Condition filter) {
        return db.fetchOptional(
                        """
                        select e.id,e.employee_no,e.name,e.status,e.version,
                            (select a.id from iam.account a where a.employee_id=e.id and a.status<>'closed')
                        from iam.employee e where e.id={0} and ({1})
                        """,
                        val(id), filter)
                .map(row -> row.into(Employee.class))
                .orElseThrow(() -> new ApiFailure(NOT_FOUND));
    }

    @GetMapping("/positions")
    ApiResponse<List<Position>> positions(@RequestParam(required = false) UUID orgId) {
        var actor = sessions.management("iam:position:view", false);
        Field<UUID> org = field(name("organization_id"), UUID.class);
        var filter = scope(actor, "iam:position:view", org);
        if (orgId != null) filter = filter.and(org.eq(orgId));
        return ok(
                db.fetch(
                                "select id,organization_id,code,name,enabled,version,suggested_role_id from iam.position where {0} order by code",
                                filter)
                        .into(Position.class));
    }

    private void checkSuggestion(SessionIdentity actor, UUID orgId, @Nullable UUID roleId) {
        if (roleId == null) return;
        var owner = field(name("r", "owner_organization_id"), UUID.class);
        require(
                db.fetchSingle(
                                """
                                with recursive ancestors as (select id,parent_id,type from iam.organization where id={0}
                                union select o.id,o.parent_id,o.type from iam.organization o join ancestors p on p.parent_id=o.id)
                                select exists(select from iam.role r where r.enabled and r.id={1} and {2} and
                                ((r.kind='system' and exists(select from ancestors where id={0} and type='HQ'))
                                or (r.kind='custom' and r.delegable and r.owner_organization_id in (select id from ancestors))))
                                """,
                                val(orgId), val(roleId), scope(actor, "iam:role:view", owner))
                        .get(0, boolean.class),
                VALIDATION_FAILED);
    }

    @PostMapping("/positions")
    ApiResponse<Position> createPosition(@Valid @RequestBody PositionCreateRequest body) {
        var actor = sessions.management("iam:position:edit", true);
        authorize(actor, "iam:position:edit", body.orgId());
        require(org(body.orgId()).enabled(), VALIDATION_FAILED);
        checkSuggestion(actor, body.orgId(), body.suggestedRoleId());
        var position =
                db.fetchOptional(
                                """
                                insert into iam.position(organization_id,code,name,suggested_role_id) values(?,?,?,?) on conflict do nothing
                                returning id,organization_id,code,name,enabled,version,suggested_role_id
                                """,
                                body.orgId(),
                                body.code(),
                                body.name(),
                                body.suggestedRoleId())
                        .map(row -> row.into(Position.class))
                        .orElseThrow(() -> new ApiFailure(RESOURCE_CONFLICT));
        log.write(
                actor,
                "position.create",
                "position",
                position.id(),
                body.orgId(),
                null,
                null,
                Map.of("code", body.code()));
        return ok(position);
    }

    @PatchMapping("/positions/{id}")
    ApiResponse<Position> editPosition(
            @PathVariable UUID id, @Valid @RequestBody PositionEditRequest body) {
        var actor = sessions.management("iam:position:edit", true);
        var before =
                db.fetchOptional(
                                "select id,organization_id,code,name,enabled,version,suggested_role_id from iam.position where id=?",
                                id)
                        .map(row -> row.into(Position.class))
                        .orElseThrow(() -> new ApiFailure(NOT_FOUND));
        authorize(actor, "iam:position:edit", before.orgId());
        checkSuggestion(actor, before.orgId(), body.suggestedRoleId());
        var updated =
                db.fetchOptional(
                                """
                                update iam.position set name=?,enabled=?,suggested_role_id=?,version=version+1 where id=? and version=?
                                returning id,organization_id,code,name,enabled,version,suggested_role_id
                                """,
                                body.name(),
                                body.enabled(),
                                body.suggestedRoleId(),
                                id,
                                body.version())
                        .map(row -> row.into(Position.class))
                        .orElseThrow(() -> new ApiFailure(RESOURCE_CONFLICT));
        log.write(
                actor,
                "position.edit",
                "position",
                id,
                before.orgId(),
                null,
                Map.of("enabled", before.enabled()),
                Map.of("enabled", updated.enabled()));
        return ok(updated);
    }

    record RoleBinding(
            UUID membershipId,
            UUID accountId,
            String username,
            String nickname,
            String organizationName,
            UUID roleId,
            String roleName,
            boolean preferred) {}

    @GetMapping("/role-bindings")
    ApiResponse<List<RoleBinding>> roleBindings(@RequestParam(required = false) UUID roleId) {
        var actor = sessions.admin("view");
        var filter =
                scope(actor, "iam:membership:view", MEMBER_ORG)
                        .and(scope(actor, "iam:organization:view", MEMBER_ORG))
                        .and(
                                scope(
                                        actor,
                                        "iam:role:view",
                                        field(name("r", "owner_organization_id"), UUID.class)));
        if (roleId != null) filter = filter.and(condition("r.id=?", roleId));
        return ok(
                db.fetch(
                                """
                                select m.id as membership_id,a.id as account_id,a.username,a.nickname,o.name as organization_name,r.id as role_id,r.name as role_name,
                                    m.default_role_id is not distinct from r.id as preferred
                                from iam.membership m
                                join iam.organization o on o.id=m.organization_id
                                join iam.account a on a.id=m.account_id
                                join iam.membership_role mr on mr.account_id=m.account_id and mr.organization_id=m.organization_id
                                join iam.role r on r.id=mr.role_id
                                where m.revoked_at is null and m.valid_from<=now()
                                    and (m.valid_until is null or m.valid_until>now()) and {0}
                                order by a.username,o.name,r.name,m.id
                                """,
                                filter)
                        .into(RoleBinding.class));
    }

    @GetMapping("/memberships")
    ApiResponse<List<Membership>> memberships(
            @RequestParam(required = false) UUID orgId,
            @RequestParam(required = false) UUID accountId) {
        var actor = sessions.management("iam:membership:view", false);
        var filter = scope(actor, "iam:membership:view", MEMBER_ORG);
        if (orgId != null) filter = filter.and(MEMBER_ORG.eq(orgId));
        if (accountId != null) filter = filter.and(condition("m.account_id=?", accountId));
        return ok(
                db.fetch(
                                """
                                select m.id,m.account_id,m.organization_id,m.valid_from,m.valid_until,m.revoked_at,m.version
                                from iam.membership m where {0} order by m.valid_from desc,m.id
                                """,
                                filter)
                        .into(Membership.class));
    }

    @GetMapping("/memberships/{id}")
    ApiResponse<Membership> membership(@PathVariable UUID id) {
        var actor = sessions.management("iam:membership:view", false);
        var member = member(id);
        authorize(actor, "iam:membership:view", member.orgId());
        return ok(member);
    }

    @PostMapping("/memberships")
    ApiResponse<Membership> createMembership(@Valid @RequestBody MembershipCreateRequest body) {
        var actor = sessions.management("iam:membership:edit", true);
        authorize(actor, "iam:membership:edit", body.orgId());
        // Confirm the account is already inside the operator's authority before linking it to
        // another organization.
        boolean known =
                sessions.resources()
                                .allows(
                                        actor.accountId(),
                                        actor.identityId(),
                                        actor.roleId(),
                                        "iam:membership:edit",
                                        null)
                        || db.fetchSingle(
                                        """
                                        select exists(select from iam.membership m where m.account_id={0} and m.revoked_at is null
                                            and m.valid_from<=clock_timestamp() and (m.valid_until is null or m.valid_until>clock_timestamp())
                                            and ({1}))
                                        """,
                                        val(body.accountId()),
                                        scope(actor, "iam:membership:edit", MEMBER_ORG))
                                .get(0, boolean.class);
        require(known, ACCESS_DENIED);
        var id =
                activateMembership(
                        body.accountId(),
                        body.orgId(),
                        body.validFrom(),
                        body.validUntil(),
                        body.positionIds());
        sessions.resources().changed();
        log.write(
                actor,
                "membership.create",
                "membership",
                id,
                body.orgId(),
                null,
                null,
                Map.of("accountId", body.accountId()));
        return ok(member(id));
    }

    @PatchMapping("/memberships/{id}")
    ApiResponse<Membership> editMembership(
            @PathVariable UUID id, @Valid @RequestBody MembershipEditRequest body) {
        var actor = sessions.management("iam:membership:edit", true);
        var before = member(id);
        authorize(actor, "iam:membership:edit", before.orgId());
        require(
                before.revokedAt() == null && before.version() == body.version(),
                RESOURCE_CONFLICT);
        require(
                body.validUntil() == null || body.validUntil().isAfter(before.validFrom()),
                VALIDATION_FAILED);
        if (body.revoked() || body.validUntil() != null)
            sessions.protectLastAdministrator(before.accountId());
        db.execute(
                """
                update iam.membership set valid_until=?,revoked_at=case when ? then clock_timestamp() else revoked_at end,
                    version=version+1 where id=?
                """,
                body.validUntil(),
                body.revoked(),
                id);
        positions(id, before.orgId(), body.positionIds());
        if (body.revoked() || body.validUntil() != null) clearIdentity(id);
        sessions.resources().changed();
        log.write(
                actor,
                "membership.edit",
                "membership",
                id,
                before.orgId(),
                null,
                null,
                Map.of("revoked", body.revoked()));
        return ok(member(id));
    }

    @PostMapping("/membership-transfers")
    ApiResponse<Membership> transferMembership(@Valid @RequestBody TransferRequest body) {
        var actor = sessions.management("iam:membership:edit", true);
        var origin = member(body.membershipId());
        authorize(actor, "iam:membership:edit", origin.orgId());
        authorize(actor, "iam:membership:edit", body.orgId());
        require(
                !origin.orgId().equals(body.orgId())
                        && origin.revokedAt() == null
                        && origin.version() == body.version(),
                RESOURCE_CONFLICT);
        sessions.protectLastAdministrator(origin.accountId());
        var target =
                activateMembership(
                        origin.accountId(), body.orgId(), null, null, body.positionIds());
        db.execute(
                "update iam.membership set revoked_at=clock_timestamp(),version=version+1 where id=?",
                origin.id());
        clearIdentity(origin.id());
        sessions.resources().changed();
        log.write(
                actor,
                "membership.transfer",
                "membership",
                target,
                body.orgId(),
                origin.orgId(),
                Map.of("membershipId", origin.id()),
                Map.of("membershipId", target));
        return ok(member(target));
    }

    private UUID activateMembership(
            UUID account,
            UUID organization,
            OffsetDateTime from,
            OffsetDateTime until,
            List<UUID> positionIds) {
        require(
                org(organization).enabled()
                        && db.fetchSingle(
                                        """
                                        select exists(select from iam.account where id=? and enabled and status in ('active','pending'))
                                        """,
                                        account)
                                .get(0, boolean.class),
                VALIDATION_FAILED);
        var start =
                from == null
                        ? db.fetchSingle("select clock_timestamp()").get(0, OffsetDateTime.class)
                        : from;
        require(until == null || until.isAfter(start), VALIDATION_FAILED);
        var id =
                db.fetchOptional(
                                """
                                insert into iam.membership(account_id,organization_id,valid_from,valid_until) values(?,?,?,?)
                                on conflict (account_id,organization_id) do update set valid_from=excluded.valid_from,
                                    valid_until=excluded.valid_until,revoked_at=null,version=iam.membership.version+1
                                where iam.membership.revoked_at is not null or iam.membership.valid_until<=clock_timestamp()
                                returning id
                                """,
                                account,
                                organization,
                                start,
                                until)
                        .orElseThrow(() -> new ApiFailure(RESOURCE_CONFLICT))
                        .get(0, UUID.class);
        clearIdentity(id);
        db.execute(
                "delete from iam.membership_role where account_id=? and organization_id=?",
                account,
                organization);
        positions(id, organization, positionIds);
        return id;
    }

    private void positions(UUID membership, UUID organization, List<UUID> positions) {
        require(
                positions.size() <= 50 && positions.stream().noneMatch(Objects::isNull),
                VALIDATION_FAILED);
        db.execute("delete from iam.membership_position where membership_id=?", membership);
        for (UUID position : new LinkedHashSet<>(positions)) {
            require(
                    db.execute(
                                    """
                                    insert into iam.membership_position(membership_id,position_id)
                                    select ?,id from iam.position where id=? and organization_id=? and enabled
                                    """,
                                    membership,
                                    position,
                                    organization)
                            == 1,
                    VALIDATION_FAILED);
        }
    }

    void clearIdentity(UUID membership) {
        db.execute(
                """
                update iam.session set identity_id=null,context_version=context_version+1
                where identity_id=? and revoked_at is null
                """,
                membership);
    }

    Organization org(UUID id) {
        return db.fetchOptional(
                        "select id,code,name,type,icon,parent_id,enabled,version from iam.organization where id=?",
                        id)
                .map(row -> row.into(Organization.class))
                .orElseThrow(() -> new ApiFailure(NOT_FOUND));
    }

    Membership member(UUID id) {
        return db.fetchOptional(
                        """
                        select id,account_id,organization_id,valid_from,valid_until,revoked_at,version from iam.membership where id=?
                        """,
                        id)
                .map(row -> row.into(Membership.class))
                .orElseThrow(() -> new ApiFailure(NOT_FOUND));
    }
}
