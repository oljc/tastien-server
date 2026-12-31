package com.tastien.iam.internal;

import static org.assertj.core.api.Assertions.assertThat;

import com.tastien.PostgresITSupport;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.jooq.DSLContext;
import org.jooq.util.jaxb.tools.XMLBuilder;
import org.jooq.util.xml.jaxb.InformationSchema;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

class IamSchemaIT extends PostgresITSupport {
    @Test
    void offlineSchemaMatchesPostgres(@Autowired DSLContext db) throws IOException {
        var schema = db.meta().filterSchemas(s -> s.getName().equals("iam")).informationSchema();
        assertThat(schema.getTables()).isNotEmpty();
        // Only table and column types are generated. Keep unrelated indexes and constraints out.
        var types =
                new InformationSchema()
                        .withSchemata(schema.getSchemata())
                        .withTables(schema.getTables())
                        .withColumns(schema.getColumns());
        for (var column : types.getColumns()) {
            if ("".equals(column.getColumnDefault())) {
                column.setColumnDefault(null);
            }
        }
        var xml = XMLBuilder.formatting().append("information_schema", types).toString();
        var snapshot = Path.of("src/main/jooq/iam.xml");
        if (Boolean.getBoolean("schema.update")) {
            Files.writeString(snapshot, xml);
        }
        assertThat(Files.readString(snapshot))
                .as("IAM schema changed. Regenerate with -Pintegration -Dschema.update=true verify")
                .isEqualTo(xml);
    }
}
