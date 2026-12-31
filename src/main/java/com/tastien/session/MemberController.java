package com.tastien.session;

import static com.tastien.session.Access.require;
import static com.tastien.web.ApiError.*;
import static com.tastien.web.ApiResponse.ok;
import static org.jooq.impl.DSL.*;

import com.tastien.web.ApiResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.util.*;
import org.jooq.DSLContext;
import org.jspecify.annotations.Nullable;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/admin")
@Transactional
class MemberController {
    private final SessionService sessions;
    private final AdminController accounts;
    private final DirectoryController directory;
    private final RoleController roles;
    private final DSLContext db;

    MemberController(
            SessionService sessions,
            AdminController accounts,
            DirectoryController directory,
            RoleController roles,
            DSLContext db) {
        this.sessions = sessions;
        this.accounts = accounts;
        this.directory = directory;
        this.roles = roles;
        this.db = db;
    }

    record MemberPost(
            UUID id,
            UUID accountId,
            UUID orgId,
            long version,
            UUID[] positionIds,
            UUID[] roleIds,
            @Nullable UUID defaultRoleId,
            boolean complete,
            String username,
            String nickname,
            @Nullable String phoneMask,
            String status,
            long accountVersion) {}

    @GetMapping("/member-posts")
    ApiResponse<List<MemberPost>> posts() {
        var actor = sessions.admin("view");
        var org = field(name("m", "organization_id"), UUID.class);
        var filter =
                sessions.resources()
                        .scope(
                                actor.accountId(),
                                actor.identityId(),
                                actor.roleId(),
                                "iam:membership:view",
                                org)
                        .and(
                                sessions.resources()
                                        .scope(
                                                actor.accountId(),
                                                actor.identityId(),
                                                actor.roleId(),
                                                "iam:organization:view",
                                                org));
        var visibleRole =
                sessions.resources()
                        .scope(
                                actor.accountId(),
                                actor.identityId(),
                                actor.roleId(),
                                "iam:role:view",
                                field(name("r", "owner_organization_id"), UUID.class));
        var visibleJob =
                sessions.resources()
                        .scope(
                                actor.accountId(),
                                actor.identityId(),
                                actor.roleId(),
                                "iam:position:view",
                                org);
        return ok(
                db.fetch(
                                """
                                select m.id,m.account_id,m.organization_id,m.version,
                                    case when {2} then array(select position_id from iam.membership_position where membership_id=m.id order by position_id) else array[]::uuid[] end,
                                    grants.ids,case when m.default_role_id=any(grants.ids) then m.default_role_id end,
                                    grants.complete and {2},a.username,a.nickname,'*******'||p.tail,a.status,a.version
                                from iam.membership m join iam.account a on a.id=m.account_id
                                left join iam.phone p on p.account_id=a.id and p.status<>'released'
                                cross join lateral (
                                    select coalesce(array_agg(r.id order by r.name) filter(where {1}),array[]::uuid[]) ids,
                                        coalesce(bool_and({1}),true) complete
                                    from iam.membership_role mr join iam.role r on r.id=mr.role_id
                                    where mr.organization_id=m.organization_id and mr.account_id=m.account_id
                                ) grants
                                where {0} and m.revoked_at is null and m.valid_from<=now() and (m.valid_until is null or m.valid_until>now()) and a.status<>'closed'
                                order by a.created_at desc,a.id,m.valid_from desc
                                """,
                                filter, visibleRole, visibleJob)
                        .into(MemberPost.class));
    }

    record Assignment(
            @NotNull UUID orgId,
            @NotEmpty @Size(max = 50) List<@NotNull UUID> positionIds,
            @NotEmpty @Size(max = 50) List<@NotNull UUID> roleIds,
            @NotNull UUID defaultRoleId,
            @NotNull Boolean confirmed) {}

    record OnboardMember(
            @NotBlank @Size(max = 100) String name,
            @NotBlank @Size(max = 64) String employeeNo,
            @NotBlank String username,
            @NotBlank String phone,
            @NotNull @Valid Assignment assignment) {}

    record ChangePost(
            @NotNull UUID accountId,
            @Nullable UUID membershipId,
            @Positive long version,
            @NotNull @Valid Assignment assignment) {}

    @PostMapping("/members")
    ApiResponse<AdminController.Created> onboard(@Valid @RequestBody OnboardMember body) {
        var post = body.assignment();
        var created =
                Objects.requireNonNull(
                        accounts.createAccount(
                                        new Protocol.CreateRequest(
                                                body.username(),
                                                body.name(),
                                                body.phone(),
                                                post.orgId()))
                                .data());
        var id =
                db.fetchSingle(
                                "select id from iam.membership where account_id=? and organization_id=?",
                                created.id(),
                                post.orgId())
                        .get(0, UUID.class);
        directory.createEmployee(
                new DirectoryController.EmployeeCreateRequest(
                        body.employeeNo(), body.name(), created.id(), post.orgId()));
        var member = directory.member(id);
        updatePost(new ChangePost(created.id(), id, member.version(), post));
        return ok(created);
    }

    @PostMapping("/member-posts")
    ApiResponse<DirectoryController.Membership> updatePost(@Valid @RequestBody ChangePost body) {
        var actor = sessions.management("iam:membership:edit", true);
        require(!actor.accountId().equals(body.accountId()), ACCESS_DENIED);
        var post = body.assignment();
        require(
                post.confirmed() && post.roleIds().contains(post.defaultRoleId()),
                VALIDATION_FAILED);
        DirectoryController.Membership member;
        if (body.membershipId() == null) {
            member =
                    Objects.requireNonNull(
                            directory
                                    .createMembership(
                                            new DirectoryController.MembershipCreateRequest(
                                                    body.accountId(),
                                                    post.orgId(),
                                                    null,
                                                    null,
                                                    post.positionIds()))
                                    .data());
        } else {
            var old = directory.member(body.membershipId());
            require(old.accountId().equals(body.accountId()), ACCESS_DENIED);
            require(old.version() == body.version(), RESOURCE_CONFLICT);
            if (old.orgId().equals(post.orgId())) {
                member =
                        Objects.requireNonNull(
                                directory
                                        .editMembership(
                                                old.id(),
                                                new DirectoryController.MembershipEditRequest(
                                                        old.version(),
                                                        old.validUntil(),
                                                        false,
                                                        post.positionIds()))
                                        .data());
            } else {
                member =
                        Objects.requireNonNull(
                                directory
                                        .transferMembership(
                                                new DirectoryController.TransferRequest(
                                                        old.id(),
                                                        old.version(),
                                                        post.orgId(),
                                                        post.positionIds()))
                                        .data());
            }
        }
        var assigned =
                Objects.requireNonNull(
                        roles.replaceMembershipRoles(
                                        member.id(),
                                        new DirectoryController.MembershipRolesRequest(
                                                member.version(), post.roleIds(), true))
                                .data());
        roles.setDefaultRole(
                member.id(),
                new RoleController.DefaultRoleRequest(assigned.version(), post.defaultRoleId()));
        return ok(directory.member(member.id()));
    }

    record StoreLinks(
            @NotNull List<@NotNull UUID> previousIds,
            @NotNull @Valid List<DirectoryController.RelationCreateRequest> links) {}

    @PutMapping("/organizations/{id}/store-links")
    ApiResponse<Boolean> updateLinks(@PathVariable UUID id, @Valid @RequestBody StoreLinks body) {
        var actor = sessions.management("iam:organization:edit", true);
        require(
                sessions.resources()
                        .allows(
                                actor.accountId(),
                                actor.identityId(),
                                actor.roleId(),
                                "iam:organization:edit",
                                id),
                ACCESS_DENIED);
        require(directory.org(id).type().equals("STORE"), VALIDATION_FAILED);
        var before =
                db.fetch(
                                "select id,type,source_id,target_id,valid_from,valid_until,version from iam.organization_relation where target_id=? and valid_until is null",
                                id)
                        .into(DirectoryController.Relation.class);
        require(
                before.size() == body.previousIds().size()
                        && new HashSet<>(body.previousIds())
                                .containsAll(
                                        before.stream()
                                                .map(DirectoryController.Relation::id)
                                                .toList()),
                RESOURCE_CONFLICT);
        var next = new LinkedHashSet<>(body.links());
        require(
                next.size() == body.links().size()
                        && next.stream().allMatch(x -> x != null && id.equals(x.targetId())),
                VALIDATION_FAILED);
        for (var old : before)
            if (!next.remove(
                    new DirectoryController.RelationCreateRequest(old.type(), old.sourceId(), id)))
                directory.endOrganizationRelation(
                        old.id(), new DirectoryController.VersionRequest(old.version()));
        for (var link : next) directory.createOrganizationRelation(link);
        return ok(true);
    }
}
