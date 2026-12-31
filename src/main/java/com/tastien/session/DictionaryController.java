package com.tastien.session;

import static com.tastien.session.Access.require;
import static com.tastien.web.ApiError.ACCESS_DENIED;
import static com.tastien.web.ApiResponse.ok;

import com.tastien.web.ApiResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.util.List;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1")
@Transactional
class DictionaryController {
    private final SessionService sessions;
    private final DictionaryService dictionaries;

    DictionaryController(SessionService sessions, DictionaryService dictionaries) {
        this.sessions = sessions;
        this.dictionaries = dictionaries;
    }

    record DictionaryCreateRequest(
            @NotBlank @Size(max = 48) @Pattern(regexp = "^[A-Z][A-Z0-9_]*$") String code,
            @NotBlank @Size(max = 64) String name,
            @Size(max = 300) String description) {}

    record DictionaryEditRequest(
            @Positive long version,
            @NotBlank @Size(max = 64) String name,
            @Size(max = 300) String description,
            @NotNull Boolean enabled) {}

    record DictionaryItemCreateRequest(
            @NotBlank @Size(max = 48) @Pattern(regexp = "^[A-Z][A-Z0-9_]*$") String code,
            @Positive long version,
            @NotBlank @Size(max = 64) String label,
            int sortOrder,
            @NotNull Boolean enabled) {}

    record DictionaryItemEditRequest(
            @Positive long version,
            @NotBlank @Size(max = 64) String label,
            int sortOrder,
            @NotNull Boolean enabled) {}

    @GetMapping("/admin/dictionaries")
    ApiResponse<List<DictionaryService.Dictionary>> listDictionaries() {
        sessions.management("platform:dictionary:view", false);
        return ok(dictionaries.list());
    }

    @GetMapping("/admin/dictionaries/{code}")
    ApiResponse<DictionaryService.Details> dictionary(@PathVariable String code) {
        sessions.management("platform:dictionary:view", false);
        return ok(dictionaries.details(code, false));
    }

    @PostMapping("/admin/dictionaries")
    ApiResponse<DictionaryService.Dictionary> createDictionary(
            @Valid @RequestBody DictionaryCreateRequest body) {
        return ok(
                dictionaries.create(
                        sessions.management("platform:dictionary:edit", false),
                        body.code(),
                        body.name(),
                        body.description()));
    }

    @PatchMapping("/admin/dictionaries/{code}")
    ApiResponse<DictionaryService.Dictionary> editDictionary(
            @PathVariable String code, @Valid @RequestBody DictionaryEditRequest body) {
        return ok(
                dictionaries.update(
                        sessions.management("platform:dictionary:edit", false),
                        code,
                        body.version(),
                        body.name(),
                        body.description(),
                        body.enabled()));
    }

    @PostMapping("/admin/dictionaries/{code}/items")
    ApiResponse<DictionaryService.Details> createDictionaryItem(
            @PathVariable String code, @Valid @RequestBody DictionaryItemCreateRequest body) {
        return ok(
                dictionaries.saveItem(
                        sessions.management("platform:dictionary:edit", false),
                        code,
                        body.code(),
                        body.version(),
                        body.label(),
                        body.sortOrder(),
                        body.enabled(),
                        true));
    }

    @PatchMapping("/admin/dictionaries/{code}/items/{itemCode}")
    ApiResponse<DictionaryService.Details> editDictionaryItem(
            @PathVariable String code,
            @PathVariable String itemCode,
            @Valid @RequestBody DictionaryItemEditRequest body) {
        return ok(
                dictionaries.saveItem(
                        sessions.management("platform:dictionary:edit", false),
                        code,
                        itemCode,
                        body.version(),
                        body.label(),
                        body.sortOrder(),
                        body.enabled(),
                        false));
    }

    @GetMapping("/dictionaries/{code}/items")
    ApiResponse<DictionaryService.Details> dictionaryOptions(@PathVariable String code) {
        var current = sessions.current();
        require(
                "STORE_FORMAT".equals(code)
                        && (current.permissions().contains("store:profile:view")
                                || current.permissions().contains("store:profile:edit")),
                ACCESS_DENIED);
        return ok(dictionaries.details(code, true));
    }
}
