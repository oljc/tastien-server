package com.tastien.session;

import com.tastien.iam.Me;
import java.util.*;

record SessionIdentity(
        UUID id,
        UUID accountId,
        long contextVersion,
        UUID identityId,
        UUID roleId,
        Me me,
        boolean app) {
    List<String> permissions() {
        return me == null ? List.of() : me.permissions();
    }
}
