/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef THEME_H
#define THEME_H


#include <GraphicsDefs.h>
#include <String.h>
#include <SupportDefs.h>


// The meaning of a colour. The colours follow the system theme, so the same
// tone is readable on a light and on a dark one.
enum Tone {
	TONE_NEUTRAL,
	TONE_GOOD,
	TONE_WARNING,
	TONE_BAD
};

// A tone as a saturated colour, for white text and for dots.
rgb_color tone_color(Tone tone);
// A tone as the background and the text of a label.
rgb_color tone_fill(Tone tone);
rgb_color tone_ink(Tone tone);

bool is_dark(rgb_color color);
rgb_color mix_color(rgb_color from, rgb_color to, float amount);

rgb_color muted_text_color();
rgb_color card_color();
rgb_color card_border_color();
rgb_color receive_color();
rgb_color send_color();

BString format_bytes(int64 bytes);
BString format_speed(float bytesPerSecond);
BString format_duration(int64 seconds);


#endif	// THEME_H
