package com.tastien.session.challenge;

import java.awt.Color;
import java.awt.Font;
import java.awt.RenderingHints;
import java.awt.Shape;
import java.awt.font.FontRenderContext;
import java.awt.image.BufferedImage;
import java.awt.image.DataBuffer;
import java.awt.image.DataBufferByte;
import java.awt.image.IndexColorModel;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.stream.MemoryCacheImageOutputStream;

final class CaptchaImage {
    private static final int WIDTH = 144;
    private static final int HEIGHT = 48;
    private static final int BRAND_RED = 0xE10600;
    private static final int ALPHA_BITS = 5;
    private static final Map<Character, Shape> GLYPHS = glyphs();
    private static final int DOT_COUNT = 88;
    private static final IndexColorModel PALETTE = palette();

    private CaptchaImage() {}

    private static Map<Character, Shape> glyphs() {
        var font = new Font(Font.SANS_SERIF, Font.BOLD, 32);
        var context = new FontRenderContext(null, true, true);
        var outlines = new HashMap<Character, Shape>();
        for (char symbol : SecureCaptchaCodeGenerator.ALPHABET.toCharArray()) {
            var glyph = font.createGlyphVector(context, new char[] {symbol});
            outlines.put(symbol, glyph.getOutline(-11, 11));
        }
        return Map.copyOf(outlines);
    }

    // Only opacity varies. The transparent background, dots and glyph edges share one palette.
    private static IndexColorModel palette() {
        int[] colors = new int[1 << ALPHA_BITS];
        for (int i = 0; i < colors.length; i++) {
            int alpha = i * 255 / (colors.length - 1);
            colors[i] = (alpha << 24) | BRAND_RED;
        }
        return new IndexColorModel(8, colors.length, colors, 0, true, 0, DataBuffer.TYPE_BYTE);
    }

    // A dot fits in a 5x5 patch, including its antialiased edge.
    private static void scatterDots(byte[] pixels) {
        var random = ThreadLocalRandom.current();
        for (int i = 0; i < DOT_COUNT; i++) {
            int center = random.nextInt(3, HEIGHT - 3) * WIDTH + random.nextInt(3, WIDTH - 3);
            double radius = random.nextDouble(0.575, 1.725);
            int opacity = random.nextInt(48, 137);
            for (int y = -2; y <= 2; y++) {
                for (int x = -2; x <= 2; x++) {
                    double coverage = radius + 0.5 - Math.sqrt(x * x + y * y);
                    if (coverage <= 0) continue;
                    int index = center + y * WIDTH + x;
                    int alpha = (int) (opacity * Math.min(1, coverage));
                    pixels[index] = (byte) Math.max(pixels[index] & 0xff, alpha);
                }
            }
        }
    }

    static String render(String code) {
        var mask = new BufferedImage(WIDTH, HEIGHT, BufferedImage.TYPE_BYTE_GRAY);
        var raster = mask.getRaster();
        byte[] pixels = ((DataBufferByte) raster.getDataBuffer()).getData();
        scatterDots(pixels);
        var graphics = mask.createGraphics();
        var random = ThreadLocalRandom.current();
        try {
            graphics.setRenderingHint(
                    RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            graphics.setColor(Color.WHITE);
            var initial = graphics.getTransform();
            for (int i = 0; i < code.length(); i++) {
                graphics.translate(22 + 33 * i, random.nextInt(21, 28));
                graphics.rotate(random.nextDouble(-0.28, 0.28));
                graphics.fill(GLYPHS.get(code.charAt(i)));
                graphics.setTransform(initial);
            }
        } finally {
            graphics.dispose();
        }

        for (int i = 0; i < pixels.length; i++) {
            pixels[i] = (byte) ((pixels[i] & 0xff) >>> (8 - ALPHA_BITS));
        }
        return encode(new BufferedImage(PALETTE, raster, false, null));
    }

    private static String encode(BufferedImage image) {
        var data = new ByteArrayOutputStream(2048);
        var writer = ImageIO.getImageWritersByFormatName("png").next();
        try (var output = new MemoryCacheImageOutputStream(data)) {
            writer.setOutput(output);
            var params = writer.getDefaultWriteParam();
            params.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
            params.setCompressionQuality(0.9f);
            writer.write(null, new IIOImage(image, null, null), params);
        } catch (IOException failure) {
            throw new UncheckedIOException(failure);
        } finally {
            writer.dispose();
        }
        return "data:image/png;base64," + Base64.getEncoder().encodeToString(data.toByteArray());
    }
}
