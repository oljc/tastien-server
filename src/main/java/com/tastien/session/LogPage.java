package com.tastien.session;

import com.tastien.web.ApiError;
import com.tastien.web.ApiFailure;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;

record LogPage<T>(List<T> items, String nextCursor) {
    record Cursor(OffsetDateTime time, UUID id) {
        static Cursor parse(String value) {
            if (value == null) return new Cursor(null, null);
            try {
                String[] parts =
                        new String(Base64.getUrlDecoder().decode(value), StandardCharsets.UTF_8)
                                .split("/", -1);
                if (parts.length != 2) throw new IllegalArgumentException();
                return new Cursor(OffsetDateTime.parse(parts[0]), UUID.fromString(parts[1]));
            } catch (RuntimeException ex) {
                throw new ApiFailure(ApiError.UNREADABLE_REQUEST);
            }
        }

        String encode() {
            return Base64.getUrlEncoder()
                    .withoutPadding()
                    .encodeToString((time + "/" + id).getBytes(StandardCharsets.UTF_8));
        }
    }

    static <T> LogPage<T> of(List<T> rows, int limit, Function<T, Cursor> key) {
        return rows.size() <= limit
                ? new LogPage<>(rows, null)
                : new LogPage<>(rows.subList(0, limit), key.apply(rows.get(limit - 1)).encode());
    }
}
