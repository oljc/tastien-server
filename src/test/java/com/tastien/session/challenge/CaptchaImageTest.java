package com.tastien.session.challenge;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Base64;
import java.util.BitSet;
import javax.imageio.ImageIO;
import org.junit.jupiter.api.Test;

class CaptchaImageTest {

    @Test
    void noiseAloneHasVariedOpacityAndClearEdges() throws IOException {
        var url = CaptchaImage.render("");
        var bytes = Base64.getDecoder().decode(url.substring(url.indexOf(',') + 1));
        var image = ImageIO.read(new ByteArrayInputStream(bytes));
        var opacities = new BitSet();
        for (int y = 0; y < image.getHeight(); y++) {
            for (int x = 0; x < image.getWidth(); x++) {
                int alpha = image.getRGB(x, y) >>> 24;
                if (alpha == 0) continue;
                assertThat(x).isBetween(1, image.getWidth() - 2);
                assertThat(y).isBetween(1, image.getHeight() - 2);
                opacities.set(alpha);
            }
        }
        assertThat(opacities.cardinality()).isGreaterThan(4);
        assertThat(opacities.get(255)).isFalse();
    }

    @Test
    void productionCodeRendersAsPngDataUrl() throws IOException {
        var code = SecureCaptchaCodeGenerator.generate();
        assertThat(code).matches("[2-9A-HJ-NP-Z]{4}");

        var url = CaptchaImage.render(code);
        assertThat(url).startsWith("data:image/png;base64,");
        var bytes = Base64.getDecoder().decode(url.substring(url.indexOf(',') + 1));
        var image = ImageIO.read(new ByteArrayInputStream(bytes));
        assertThat(image.getWidth()).isEqualTo(144);
        assertThat(image.getHeight()).isEqualTo(48);
        int transparent = 0;
        boolean[] visible = new boolean[4];
        for (int y = 0; y < image.getHeight(); y++) {
            for (int x = 0; x < image.getWidth(); x++) {
                int pixel = image.getRGB(x, y);
                int alpha = pixel >>> 24;
                if (alpha == 0) {
                    transparent++;
                } else {
                    assertThat(pixel & 0xffffff).isEqualTo(0xE10600);
                    if (alpha == 255) visible[x / 36] = true;
                }
            }
        }
        assertThat(transparent).isGreaterThan(image.getWidth() * image.getHeight() / 3);
        assertThat(visible).containsOnly(true);
    }
}
