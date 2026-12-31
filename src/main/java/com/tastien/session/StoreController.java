package com.tastien.session;

import static com.tastien.session.Access.require;
import static com.tastien.web.ApiError.*;
import static com.tastien.web.ApiResponse.ok;
import static org.jooq.impl.DSL.*;

import com.tastien.web.*;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.util.Map;
import java.util.UUID;
import org.jooq.Condition;
import org.jooq.DSLContext;
import org.jooq.Field;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1")
@Transactional
class StoreController {
    private final SessionService sessions;
    private final DSLContext db;
    private final DictionaryService dictionaries;
    private final OperationLog log;

    StoreController(
            SessionService sessions,
            DSLContext db,
            DictionaryService dictionaries,
            OperationLog log) {
        this.sessions = sessions;
        this.db = db;
        this.dictionaries = dictionaries;
        this.log = log;
    }

    private static final Field<UUID> ORGANIZATION = field(name("s", "organization_id"), UUID.class);
    private static final String FROM =
            """
            from master.store s join platform.dictionary_item i
                on i.dictionary_code=s.format_type_code and i.code=s.format_code
            """;
    private static final String SELECT =
            """
            select s.id,s.organization_id,s.code,s.name,s.format_code,i.label,i.enabled,s.address,s.status,s.version
            """;

    record Store(
            UUID id,
            UUID orgId,
            String code,
            String name,
            String formatCode,
            String formatName,
            boolean formatEnabled,
            String address,
            String status,
            long version) {}

    record StoreCreateRequest(
            @NotNull UUID orgId,
            @NotBlank @Size(max = 48) String code,
            @NotBlank @Size(max = 120) String name,
            @NotBlank @Size(max = 48) String formatCode,
            @Size(max = 250) String address) {}

    record StoreEditRequest(
            @Positive long version,
            @NotBlank @Size(max = 120) String name,
            @NotBlank @Size(max = 48) String formatCode,
            @Size(max = 250) String address,
            @NotNull @Pattern(regexp = "active|inactive") String status) {}

    @GetMapping("/stores")
    ApiResponse<Page<Store>> stores(
            @RequestParam(defaultValue = "1") int page,
            @RequestParam(defaultValue = "20") int pageSize,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) String formatCode,
            @RequestParam(required = false) UUID orgId) {
        require(page > 0 && pageSize >= 1 && pageSize <= 100, UNREADABLE_REQUEST);
        var actor = sessions.current();
        require(actor.permissions().contains("store:profile:view"), ACCESS_DENIED);
        var filter =
                sessions.resources()
                        .scope(
                                actor.accountId(),
                                actor.identityId(),
                                actor.roleId(),
                                "store:profile:view",
                                ORGANIZATION);
        if (keyword != null)
            filter =
                    filter.and(
                            condition(
                                    "strpos(lower(s.name),lower(?))>0 or strpos(lower(s.code),lower(?))>0",
                                    keyword,
                                    keyword));
        if (formatCode != null) filter = filter.and(condition("s.format_code=?", formatCode));
        if (orgId != null) filter = filter.and(ORGANIZATION.eq(orgId));
        var total =
                db.fetchSingle("select count(*) " + FROM + " where {0}", filter).get(0, long.class);
        var rows =
                db.fetch(
                                SELECT
                                        + FROM
                                        + " where {0} order by s.code,s.id limit {1} offset {2}",
                                filter,
                                val(pageSize),
                                val((long) (page - 1) * pageSize))
                        .into(Store.class);
        return ok(new Page<>(rows, page, pageSize, total));
    }

    @GetMapping("/stores/{id}")
    ApiResponse<Store> store(@PathVariable UUID id) {
        var actor = sessions.current();
        require(actor.permissions().contains("store:profile:view"), ACCESS_DENIED);
        return ok(
                get(
                        id,
                        sessions.resources()
                                .scope(
                                        actor.accountId(),
                                        actor.identityId(),
                                        actor.roleId(),
                                        "store:profile:view",
                                        ORGANIZATION),
                        false));
    }

    @PostMapping("/admin/stores")
    ApiResponse<Store> createStore(@Valid @RequestBody StoreCreateRequest body) {
        var actor = sessions.management("store:profile:edit", false);
        require(
                sessions.resources()
                        .allows(
                                actor.accountId(),
                                actor.identityId(),
                                actor.roleId(),
                                "store:profile:edit",
                                body.orgId()),
                ACCESS_DENIED);
        require(
                db.fetchSingle(
                                "select exists(select from iam.organization where id=? and type='STORE' and enabled)",
                                body.orgId())
                        .get(0, boolean.class),
                VALIDATION_FAILED);
        dictionaries.checkEnabledItem("STORE_FORMAT", body.formatCode());
        var row =
                db.fetchOptional(
                                """
                                insert into master.store(organization_id,code,name,format_code,address)
                                values(?,?,?,?,?) on conflict do nothing returning id
                                """,
                                body.orgId(),
                                body.code(),
                                body.name(),
                                body.formatCode(),
                                body.address())
                        .orElseThrow(() -> new ApiFailure(RESOURCE_CONFLICT));
        var id = row.get(0, UUID.class);
        log.write(
                actor,
                "store.create",
                "store",
                id,
                body.orgId(),
                null,
                null,
                Map.of("code", body.code(), "formatCode", body.formatCode()));
        return ok(get(id, trueCondition(), false));
    }

    @PatchMapping("/admin/stores/{id}")
    ApiResponse<Store> editStore(@PathVariable UUID id, @Valid @RequestBody StoreEditRequest body) {
        var actor = sessions.management("store:profile:edit", false);
        var before =
                get(
                        id,
                        sessions.resources()
                                .scope(
                                        actor.accountId(),
                                        actor.identityId(),
                                        actor.roleId(),
                                        "store:profile:edit",
                                        ORGANIZATION),
                        true);
        require(before.version() == body.version(), RESOURCE_CONFLICT);
        if (!before.formatCode().equals(body.formatCode()))
            dictionaries.checkEnabledItem("STORE_FORMAT", body.formatCode());
        db.execute(
                """
                update master.store set name=?,format_code=?,address=?,status=?,version=version+1,updated_at=now() where id=?
                """,
                body.name(),
                body.formatCode(),
                body.address(),
                body.status(),
                id);
        log.write(
                actor,
                "store.edit",
                "store",
                id,
                before.orgId(),
                null,
                Map.of("name", before.name(), "formatCode", before.formatCode()),
                Map.of("name", body.name(), "formatCode", body.formatCode()));
        return ok(get(id, trueCondition(), false));
    }

    private Store get(UUID id, Condition filter, boolean lock) {
        return db.fetchOptional(
                        SELECT
                                + FROM
                                + " where s.id={0} and ({1})"
                                + (lock ? " for update of s" : ""),
                        val(id),
                        filter)
                .map(row -> row.into(Store.class))
                .orElseThrow(() -> new ApiFailure(NOT_FOUND));
    }
}
