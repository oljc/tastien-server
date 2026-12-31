package com.tastien.session;

import static com.tastien.web.ApiError.*;

import com.tastien.web.*;

final class Access {
    static void require(boolean ok, ApiError error) {
        if (!ok) throw new ApiFailure(error);
    }

    static void check(boolean ok) {
        require(ok, INVALID_AUTHORIZATION);
    }

    static String phone(String text) {
        require(text != null && text.matches("(?:\\+86)?1[3-9][0-9]{9}"), UNREADABLE_REQUEST);
        return "+86" + text.substring(text.length() - 11);
    }
}
