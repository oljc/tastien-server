package com.tastien.session;

import static com.tastien.session.Access.require;
import static com.tastien.web.ApiError.*;

import com.tastien.web.ApiFailure;
import java.time.OffsetDateTime;
import java.util.*;
import org.jooq.DSLContext;
import org.springframework.stereotype.Service;

@Service
record DictionaryService(DSLContext db, OperationLog log) {
    record Dictionary(
            String code,
            String name,
            String description,
            boolean enabled,
            long version,
            OffsetDateTime createdAt,
            OffsetDateTime updatedAt) {}

    record Item(String code, String label, int sortOrder, boolean enabled, long references) {}

    record Details(Dictionary dictionary, List<Item> items) {}

    List<Dictionary> list() {
        return db.fetch(
                        "select code,name,description,enabled,version,created_at,updated_at from platform.dictionary order by code")
                .into(Dictionary.class);
    }

    Dictionary get(String code, boolean lock) {
        return db.fetchOptional(
                        "select code,name,description,enabled,version,created_at,updated_at from platform.dictionary where code=?"
                                + (lock ? " for update" : ""),
                        code)
                .map(row -> row.into(Dictionary.class))
                .orElseThrow(() -> new ApiFailure(NOT_FOUND));
    }

    Details details(String code, boolean enabledOnly) {
        var dictionary = get(code, false);
        return new Details(
                dictionary,
                enabledOnly && !dictionary.enabled() ? List.of() : items(code, enabledOnly));
    }

    private List<Item> items(String code, boolean enabledOnly) {
        return db.fetch(
                        """
                        select i.code,i.label,i.sort_order,i.enabled,
                            case when ? then 0 else (select count(*) from master.store s
                            where s.format_type_code=i.dictionary_code and s.format_code=i.code) end as references
                        from platform.dictionary_item i where i.dictionary_code=? and (not ? or i.enabled)
                        order by sort_order,code
                        """,
                        enabledOnly,
                        code,
                        enabledOnly)
                .into(Item.class);
    }

    Dictionary create(SessionIdentity actor, String code, String name, String description) {
        require(
                db.execute(
                                """
                                insert into platform.dictionary(code,name,description) values(?,?,?)
                                on conflict do nothing
                                """,
                                code,
                                name,
                                description)
                        == 1,
                RESOURCE_CONFLICT);
        log.write(
                actor,
                "dictionary.create",
                "dictionary",
                code,
                null,
                null,
                null,
                Map.of("name", name));
        return get(code, false);
    }

    Dictionary update(
            SessionIdentity actor,
            String code,
            long version,
            String name,
            String description,
            boolean enabled) {
        var before = checked(code, version);
        db.execute(
                """
                update platform.dictionary set name=?,description=?,enabled=?,version=version+1,updated_at=now() where code=?
                """,
                name,
                description,
                enabled,
                code);
        log.write(
                actor,
                "dictionary.edit",
                "dictionary",
                code,
                null,
                null,
                Map.of("name", before.name(), "enabled", before.enabled()),
                Map.of("name", name, "enabled", enabled));
        return get(code, false);
    }

    Details saveItem(
            SessionIdentity actor,
            String code,
            String itemCode,
            long version,
            String label,
            int order,
            boolean enabled,
            boolean create) {
        checked(code, version);
        var previous =
                items(code, false).stream()
                        .filter(i -> i.code().equals(itemCode))
                        .findFirst()
                        .orElse(null);
        if (create) {
            require(
                    db.execute(
                                    """
                                    insert into platform.dictionary_item(dictionary_code,code,label,sort_order,enabled)
                                    values(?,?,?,?,?) on conflict do nothing
                                    """,
                                    code,
                                    itemCode,
                                    label,
                                    order,
                                    enabled)
                            == 1,
                    RESOURCE_CONFLICT);
        } else {
            require(previous != null, NOT_FOUND);
            db.execute(
                    """
                    update platform.dictionary_item set label=?,sort_order=?,enabled=?,updated_at=now()
                    where dictionary_code=? and code=?
                    """,
                    label,
                    order,
                    enabled,
                    code,
                    itemCode);
        }
        db.execute(
                "update platform.dictionary set version=version+1,updated_at=now() where code=?",
                code);
        log.write(
                actor,
                create ? "dictionary.item.create" : "dictionary.item.edit",
                "dictionary",
                code + "/" + itemCode,
                null,
                null,
                previous == null
                        ? null
                        : Map.of("label", previous.label(), "enabled", previous.enabled()),
                Map.of("label", label, "enabled", enabled, "sortOrder", order));
        return details(code, false);
    }

    void checkEnabledItem(String type, String item) {
        require(
                get(type, true).enabled()
                        && db.fetchSingle(
                                        """
                                        select exists (select from platform.dictionary_item where dictionary_code=? and code=? and enabled)
                                        """,
                                        type,
                                        item)
                                .get(0, boolean.class),
                VALIDATION_FAILED);
    }

    private Dictionary checked(String code, long version) {
        var dictionary = get(code, true);
        require(dictionary.version() == version, RESOURCE_CONFLICT);
        return dictionary;
    }
}
