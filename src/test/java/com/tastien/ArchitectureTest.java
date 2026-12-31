package com.tastien;

import org.junit.jupiter.api.Test;
import org.springframework.modulith.core.ApplicationModules;

class ArchitectureTest {
    @Test
    void verifyPublicModuleBoundaries() {
        ApplicationModules.of(TastienApplication.class).verify();
    }
}
