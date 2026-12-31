package com.tastien.session;

import static com.tastien.session.Access.*;
import static com.tastien.session.CryptoService.*;
import static com.tastien.web.ApiError.*;

import com.tastien.iam.*;
import com.tastien.web.*;
import jakarta.servlet.http.*;
import java.time.OffsetDateTime;
import java.util.*;
import org.jooq.DSLContext;
import org.jooq.Record;
import org.springframework.stereotype.Service;

@Service
record SessionService(
        DSLContext db,
        IdentityService identities,
        ResourceAuthorization resources,
        PlatformMenus platformMenus,
        RoleMenus roleMenus,
        CryptoService crypto,
        Audit audit,
        HttpServletRequest request) {
    static boolean app(HttpServletRequest r) {
        return r.getHeader("Cookie") == null
                && r.getHeader("Origin") == null
                && r.getHeader("Sec-Fetch-Site") == null
                && "1".equals(r.getHeader("X-App"));
    }

    SessionIdentity current() {
        var s = (SessionIdentity) request.getAttribute("iam");
        require(s != null, SESSION_EXPIRED);
        return s;
    }

    private static final String VALID =
            """
            s.revoked_at is null and s.expires_at>clock_timestamp() and s.idle_until>clock_timestamp()
            and s.auth_version=a.auth_version and a.enabled and not a.mfa_required and a.status='active'
            """;

    String signingKey(HttpServletRequest r) {
        boolean app = app(r);
        UUID id;
        if (app) {
            String header = r.getHeader("Authorization");
            require(header != null, TOKEN_EXPIRED);
            require(header.startsWith("Bearer "), TOKEN_EXPIRED);
            var found =
                    db.fetchOne(
                            "select session_id from iam.token where digest=? and type='access' and expires_at>now() and revoked_at is null",
                            crypto.digest("token", header.substring(7)));
            id = found == null ? null : found.get(0, UUID.class);
            require(id != null, TOKEN_EXPIRED);
        } else {
            var sess = r.getSession(false);
            if (sess == null || !(sess.getAttribute("iam") instanceof UUID sid))
                throw new ApiFailure(SESSION_EXPIRED);
            id = sid;
        }
        Record row =
                db.fetchOne(
                        """
                        select s.*,m.organization_id from iam.session s join iam.account a on a.id=s.account_id
                        left join iam.membership m on m.id=s.identity_id and m.account_id=s.account_id
                        where s.id=? and (s.client in ('ios','android'))=? and
                        """
                                + VALID,
                        id,
                        app);
        require(row != null, SESSION_EXPIRED);
        r.setAttribute("signedSession", row);
        return row.get("signing_key", String.class);
    }

    SessionIdentity resolve(HttpServletRequest r) {
        return resolve(r, false);
    }

    private SessionIdentity resolve(HttpServletRequest r, boolean retried) {
        Record row = (Record) r.getAttribute("signedSession");
        var id = row.get("id", UUID.class);
        boolean app = app(r);
        UUID account = row.get("account_id", UUID.class);
        UUID org = row.get("organization_id", UUID.class);
        UUID membership = row.get("identity_id", UUID.class);
        UUID roleId = row.get("current_role_id", UUID.class);
        long version = row.get("context_version", Long.class);
        UUID selectedRole = null;
        Me me = null;
        if (org != null && membership != null) {
            var options = roleChoices(account, membership);
            selectedRole =
                    roleId != null && options.contains(roleId)
                            ? roleId
                            : preferredRole(membership, options, roleId == null);
            if (selectedRole != null)
                me = identities.context(account, org, selectedRole).orElse(null);
        }
        UUID selectedIdentity = me == null ? null : membership;
        if (selectedIdentity == null) selectedRole = null;
        if (!Objects.equals(selectedIdentity, membership)
                || !Objects.equals(selectedRole, roleId)) {
            int updated =
                    db.execute(
                            """
                            update iam.session set identity_id=?,current_role_id=?,context_version=context_version+1
                            where id=? and context_version=? and revoked_at is null
                            """,
                            selectedIdentity,
                            selectedRole,
                            id,
                            version);
            if (updated != 1) {
                require(!retried, CONTEXT_CHANGED);
                signingKey(r);
                return resolve(r, true);
            }
            version++;
        }
        if (!app)
            db.execute(
                    "update iam.session set last_seen_at=now(),idle_until=now()+interval '30 minutes' where id=? and last_seen_at<now()-interval '30 seconds'",
                    id);
        return new SessionIdentity(id, account, version, selectedIdentity, selectedRole, me, app);
    }

    record Identity(
            UUID id,
            UUID orgId,
            String orgName,
            String title,
            @org.jspecify.annotations.Nullable UUID roleId) {}

    private List<UUID> roleChoices(UUID account, UUID membership) {
        return db.fetch(
                        """
                        select r.id from iam.role r join iam.membership_role mr on mr.role_id=r.id
                          join iam.membership m on m.account_id=mr.account_id and m.organization_id=mr.organization_id
                        where m.id=? and m.account_id=? and r.enabled order by r.name,r.id
                        """,
                        membership,
                        account)
                .getValues(0, UUID.class);
    }

    private UUID preferredRole(UUID membership, List<UUID> options, boolean useRemembered) {
        if (options.isEmpty()) return null;
        var row =
                db.fetchSingle(
                        """
                        select m.default_role_id, last.role_id from iam.membership m
                          left join iam.membership_last_role last on last.membership_id=m.id where m.id=?
                        """,
                        membership);
        UUID previous = row.get(1, UUID.class);
        UUID fallback = row.get(0, UUID.class);
        if (useRemembered && previous != null && options.contains(previous)) return previous;
        if (fallback != null && options.contains(fallback)) return fallback;
        return useRemembered && options.size() == 1 ? options.getFirst() : null;
    }

    private List<Identity> workingChoices(UUID account) {
        var membershipIds =
                choices(account).stream()
                        .map(Identity::id)
                        .collect(java.util.stream.Collectors.toSet());
        return db
                .fetch(
                        """
                        select m.id,o.id org_id,o.name org_name,r.name title,r.id role_id
                        from iam.membership m join iam.organization o on o.id=m.organization_id
                          join iam.membership_role mr on mr.account_id=m.account_id and mr.organization_id=m.organization_id
                          join iam.role r on r.id=mr.role_id and r.enabled
                        where m.account_id=? order by o.name,r.name,m.id,r.id
                        """,
                        account)
                .into(Identity.class)
                .stream()
                .filter(identity -> membershipIds.contains(identity.id()))
                .toList();
    }

    List<Identity> choices(UUID account) {
        var base = identities.context(account, null);
        if (base.isEmpty()) return List.of();
        var roles =
                db.fetch(
                                """
                                select m.id,string_agg(r.name,'、' order by r.name) as title
                                from iam.membership m join iam.membership_role mr using(account_id,organization_id)
                                join iam.role r on r.id=mr.role_id and r.enabled
                                where m.account_id=? group by m.id
                                """,
                                account)
                        .intoMap("id", "title");
        return base.get().organizations().stream()
                .map(o ->
                        new Identity(
                                o.identityId(),
                                o.id(),
                                o.name(),
                                Objects.toString(roles.get(o.identityId()), o.type()),
                                null))
                .toList();
    }

    record Account(UUID id, String username, String name, String phoneMask, String avatar) {}

    record Profile(
            Account account,
            Identity identity,
            int identityCount,
            List<Identity> identities,
            long contextVersion,
            long authorizationVersion,
            List<String> permissions,
            List<Me.Menu> menus,
            String next,
            long roleMenuVersion) {}

    Profile profile(SessionIdentity s) {
        long authorizationVersion = resources.revision();
        var account =
                db.fetchSingle(
                                "select a.id,username,nickname,'*******'||p.tail mask,avatar from iam.account a left join iam.phone p on p.account_id=a.id and p.status='verified' where a.id=?",
                                s.accountId())
                        .into(Account.class);
        var list = workingChoices(s.accountId());
        var current =
                list.stream()
                        .filter(i ->
                                i.id().equals(s.identityId())
                                        && Objects.equals(i.roleId(), s.roleId()))
                        .findFirst()
                        .orElse(null);
        var configuration = current != null ? roleMenus.read(s.roleId()) : null;
        var menu =
                configuration == null
                        ? List.<Me.Menu>of()
                        : platformMenus.resolveRole(configuration.nodes());
        return new Profile(
                account,
                current,
                list.size(),
                list,
                s.contextVersion(),
                authorizationVersion,
                current == null ? List.of() : s.permissions(),
                menu,
                current != null ? "home" : list.isEmpty() ? "empty" : "select",
                configuration == null ? 0 : configuration.version());
    }

    Profile select(UUID identity, UUID requestedRole) {
        resources.lockRevision(false);
        var s = current();
        checkContext(s);
        var target =
                choices(s.accountId()).stream()
                        .filter(i -> i.id().equals(identity))
                        .findFirst()
                        .orElseThrow(() -> new ApiFailure(ACCESS_DENIED));
        var available = roleChoices(s.accountId(), target.id());
        var role =
                requestedRole == null ? preferredRole(target.id(), available, true) : requestedRole;
        require(role != null && available.contains(role), ACCESS_DENIED);
        require(
                db.execute(
                                "update iam.session set identity_id=?,current_role_id=?,context_version=context_version+1 where id=? and context_version=? and revoked_at is null",
                                target.id(),
                                role,
                                s.id(),
                                s.contextVersion())
                        == 1,
                CONTEXT_CHANGED);
        db.execute(
                """
                insert into iam.membership_last_role(membership_id,role_id) values(?,?)
                on conflict(membership_id) do update set role_id=excluded.role_id
                """,
                target.id(),
                role);
        audit.write(s.accountId(), "switch", "ok");
        signingKey(request);
        var changed = resolve(request);
        require(changed != null, SESSION_EXPIRED);
        return profile(changed);
    }

    SessionIdentity admin(String permission) {
        var s =
                management(
                        "iam:account:" + permission,
                        !List.of("view", "audit").contains(permission));
        require(
                "HQ".equals(s.me().currentOrganization().type())
                        && resources.allows(
                                s.accountId(),
                                s.identityId(),
                                s.roleId(),
                                "iam:account:" + permission,
                                null)
                        && resources.allows(
                                s.accountId(),
                                s.identityId(),
                                s.roleId(),
                                "iam:account:" + permission,
                                s.me().currentOrganization().id()),
                ACCESS_DENIED);
        return s;
    }

    SessionIdentity management(String permission, boolean changesAuthorization) {
        var s = current();
        checkContext(s);
        require(s.me() != null, ACCESS_DENIED);
        resources.lockRevision(changesAuthorization);
        require(
                db.fetchOne(
                                "select s.id from iam.session s join iam.account a on a.id=s.account_id where s.id=? and s.context_version=? and s.identity_id=? and "
                                        + VALID
                                        + " for update of s",
                                s.id(),
                                s.contextVersion(),
                                s.identityId())
                        != null,
                CONTEXT_CHANGED);
        var fresh =
                identities
                        .context(s.accountId(), s.me().currentOrganization().id(), s.roleId())
                        .orElseThrow(() -> new ApiFailure(CONTEXT_CHANGED));
        require(fresh.permissions().contains(permission), ACCESS_DENIED);
        if (permission.startsWith("platform:menu:")
                || permission.startsWith("platform:dictionary:")) {
            require(
                    resources.allows(s.accountId(), s.identityId(), s.roleId(), permission, null),
                    ACCESS_DENIED);
        }
        return new SessionIdentity(
                s.id(),
                s.accountId(),
                s.contextVersion(),
                s.identityId(),
                s.roleId(),
                fresh,
                s.app());
    }

    void protectLastAdministrator(UUID account) {
        boolean platformAdministrator =
                db.fetchExists(
                        org.jooq
                                .impl
                                .DSL
                                .selectOne()
                                .from("iam.membership_role mr join iam.role r on r.id=mr.role_id")
                                .where("mr.account_id=? and r.code='SUPER_ADMIN'", account));
        if (!platformAdministrator) return;
        require(
                db.fetchSingle(
                                """
                                select exists (
                                    select from iam.membership_role mr join iam.role r on r.id=mr.role_id
                                    join iam.membership m using (account_id,organization_id)
                                    join iam.organization o on o.id=m.organization_id
                                    join iam.account a on a.id=mr.account_id
                                    where mr.account_id<>? and r.code='SUPER_ADMIN' and r.enabled
                                      and o.type='HQ' and o.enabled and a.enabled and not a.mfa_required and a.status='active'
                                      and m.revoked_at is null and m.valid_until is null and m.valid_from<=clock_timestamp()
                                )
                                """,
                                account)
                        .get(0, boolean.class),
                RESOURCE_CONFLICT);
    }

    void checkContext(SessionIdentity s) {
        require(
                Long.toString(s.contextVersion()).equals(request.getHeader("X-Context-Version")),
                CONTEXT_CHANGED);
    }

    record Login(
            String next,
            String accessToken,
            String refreshToken,
            Integer expiresIn,
            Integer refreshExpiresIn,
            String grant,
            String phoneMask,
            UUID authorizationId,
            Profile me) {}

    Login login(UUID account, String client, String method) {
        var membershipIds = workingChoices(account).stream().map(Identity::id).distinct().toList();
        UUID identity = membershipIds.size() == 1 ? membershipIds.getFirst() : null;
        UUID initialRole =
                identity == null
                        ? null
                        : preferredRole(identity, roleChoices(account, identity), true);
        if (initialRole == null) identity = null;
        boolean mobile = app(request);
        String ua = Objects.toString(request.getHeader("User-Agent"), client);
        UUID id =
                db.fetchSingle(
                                """
                                insert into iam.session(account_id,identity_id,current_role_id,client,method,device_name,ip,ua,auth_version,idle_until,expires_at,signing_key)
                                select id,?,?,?,?,left(?,128),?::inet,left(?,512),auth_version,
                                now()+cast(? as interval),now()+cast(? as interval),? from iam.account where id=? and status='active' returning id
                                """,
                                identity,
                                initialRole,
                                client,
                                method,
                                ua,
                                request.getRemoteAddr(),
                                ua,
                                mobile ? "30 days" : "30 minutes",
                                mobile ? "90 days" : "12 hours",
                                RequestProof.current(request).jwk(),
                                account)
                        .get(0, UUID.class);
        db.execute("update iam.account set last_login_at=now() where id=?", account);
        audit.write(account, "login", "ok");
        var next = membershipIds.isEmpty() ? "empty" : identity == null ? "select" : "home";
        if (mobile) return tokens(id, null, next);
        var session = request.getSession();
        if (session.getAttribute("iam") instanceof UUID old) revoke(old, "replace");
        request.changeSessionId();
        session.setAttribute("iam", id);
        session.setMaxInactiveInterval(1800);

        signingKey(request);
        return new Login(
                "authenticated",
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                profile(resolve(request)));
    }

    private Login tokens(UUID sid, UUID parent, String next) {
        String access = secret(), refresh = secret();
        db.execute(
                """
                insert into iam.token(session_id,family_id,parent_id,type,digest,expires_at)
                values(?,?,?,'access',?,now()+interval '15 minutes'),(?,?,?,'refresh',?,now()+interval '30 days')
                """,
                sid,
                sid,
                parent,
                crypto.digest("token", access),
                sid,
                sid,
                parent,
                crypto.digest("token", refresh));
        return new Login(next, access, refresh, 900, 2592000, null, null, null, null);
    }

    Login refresh(String token) {
        var row =
                db.fetchOne(
                        """
                        select t.id,t.used_at,s.id sid,s.account_id,s.signing_key from iam.token t join iam.session s on s.id=t.session_id
                        join iam.account a on a.id=s.account_id where t.type='refresh' and t.digest=? and t.revoked_at is null and
                        """
                                + VALID
                                + " for update of t,s",
                        crypto.digest("token", token));
        require(
                app(request)
                        && row != null
                        && RequestProof.current(request)
                                .jwk()
                                .equals(row.get("signing_key", String.class)),
                REFRESH_INVALID);
        var sid = row.get("sid", UUID.class);
        if (row.get("used_at") != null) {
            revoke(sid, "replay");
            audit.write(row.get("account_id", UUID.class), "replay", "blocked");
            throw new ApiFailure(REFRESH_INVALID);
        }
        require(
                db.execute(
                                "update iam.token set used_at=now() where id=? and expires_at>now()",
                                row.get("id"))
                        == 1,
                REFRESH_INVALID);
        db.execute(
                "update iam.session set idle_until=now()+interval '30 days',last_seen_at=now() where id=?",
                sid);
        return tokens(sid, row.get("id", UUID.class), "refresh");
    }

    void revoke(UUID id, String reason) {
        db.execute(
                "update iam.session set revoked_at=now(),reason=? where id=? and revoked_at is null",
                reason,
                id);
    }

    void revokeAll(UUID account, String reason) {
        db.execute(
                "update iam.account set auth_version=auth_version+1,updated_at=now() where id=?",
                account);
        db.execute(
                "update iam.session set revoked_at=now(),reason=? where account_id=? and revoked_at is null",
                reason,
                account);
        audit.write(account, reason, "ok");
    }

    void clearBrowser() {
        if (!app(request)) {
            var session = request.getSession(false);
            if (session != null) session.invalidate();
        }
    }

    record Device(
            UUID id,
            String client,
            String deviceName,
            String method,
            OffsetDateTime createdAt,
            OffsetDateTime lastSeenAt,
            boolean current) {}

    List<Device> devices(UUID account) {
        return db.fetch(
                        "select id,client,device_name,method,created_at,last_seen_at,id=? as current from iam.session where account_id=? and revoked_at is null and expires_at>now() and idle_until>now() order by created_at desc",
                        current().id(),
                        account)
                .into(Device.class);
    }
}
