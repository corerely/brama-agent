<?php

declare(strict_types=1);

namespace Brama;

final class CaptchaChallenge
{
    public const FIELD = '__brama_captcha';

    public const LENGTH = 6;
    /** Leaves out characters that look alike once tilted, such as 5 and S or 8 and B. */
    private const ALPHABET = '3479ACDEFHJKLMNPRTUWXY';
    private const SCALE = 3;
    private const WIDTH = 240;
    private const HEIGHT = 64;

    /** @return array{answer: string, png: string}|null */
    public static function generate(): ?array
    {
        if (!function_exists('imagecreatetruecolor') || !function_exists('imagepng')) {
            return null;
        }

        $image = @imagecreatetruecolor(self::WIDTH, self::HEIGHT);
        $fontWidth = imagefontwidth(5);
        $fontHeight = imagefontheight(5);
        $small = @imagecreatetruecolor($fontWidth, $fontHeight);
        // Tilting the font at its own size drops strokes, so each letter is enlarged first.
        $large = @imagecreatetruecolor($fontWidth * self::SCALE, $fontHeight * self::SCALE);
        if ($image === false || $small === false || $large === false) {
            return null;
        }
        $clear = 0x7f17243b;
        imagealphablending($small, false);
        imagealphablending($large, false);
        imagefill($image, 0, 0, 0xf7f8fa);
        imagesetthickness($image, 2);
        for ($line = 0; $line < 8; $line++) {
            imageline($image, 0, random_int(0, self::HEIGHT - 1), self::WIDTH - 1, random_int(0, self::HEIGHT - 1), 0xa6b3c4);
        }

        $answer = '';
        for ($index = 0; $index < self::LENGTH; $index++) {
            $letter = self::ALPHABET[random_int(0, strlen(self::ALPHABET) - 1)];
            $answer .= $letter;

            imagefilledrectangle($small, 0, 0, $fontWidth - 1, $fontHeight - 1, $clear);
            imagechar($small, 5, 0, 0, $letter, 0x17243b);
            imagecopyresized($large, $small, 0, 0, 0, 0, imagesx($large), imagesy($large), $fontWidth, $fontHeight);
            $tilted = @imagerotate($large, random_int(-20, 20), $clear);
            if ($tilted === false) {
                return null;
            }
            $x = $index * 38 + 22 - intdiv(imagesx($tilted), 2) + random_int(-2, 2);
            $y = intdiv(self::HEIGHT - imagesy($tilted), 2) + random_int(-4, 4);
            imagecopy($image, $tilted, $x, $y, 0, 0, imagesx($tilted), imagesy($tilted));
        }

        if (!ob_start()) {
            return null;
        }
        try {
            $written = @imagepng($image);
            $png = ob_get_contents();
        } finally {
            ob_end_clean();
        }

        return $written && $png !== false && $png !== '' ? ['answer' => $answer, 'png' => $png] : null;
    }
}
