package com.tastien.iam;

import com.tastien.iam.internal.IdentityRepository;
import java.util.Optional;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class IdentityService {
    private final IdentityRepository repository;

    public IdentityService(IdentityRepository repository) {
        this.repository = repository;
    }

    /**
     * A null organization selects the first active affiliation. An explicit choice never falls
     * back.
     */
    @Transactional(readOnly = true)
    public Optional<Me> context(UUID userId, @Nullable UUID organizationId) {
        return repository.context(userId, organizationId);
    }

    @Transactional(readOnly = true)
    public Optional<Me> context(UUID userId, UUID organizationId, UUID roleId) {
        return repository.context(userId, organizationId, roleId);
    }
}
