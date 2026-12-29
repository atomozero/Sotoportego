/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "Theme.h"

#include <Catalog.h>
#include <InterfaceDefs.h>


#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "Units"


bool
is_dark(rgb_color color)
{
	return (color.red * 299 + color.green * 587 + color.blue * 114) / 1000
		< 128;
}


rgb_color
mix_color(rgb_color from, rgb_color to, float amount)
{
	return make_color((uint8)(from.red + (to.red - from.red) * amount),
		(uint8)(from.green + (to.green - from.green) * amount),
		(uint8)(from.blue + (to.blue - from.blue) * amount));
}


rgb_color
tone_color(Tone tone)
{
	switch (tone) {
		case TONE_GOOD:
			return make_color(30, 125, 65);
		case TONE_WARNING:
			return make_color(175, 95, 0);
		case TONE_BAD:
			return make_color(192, 50, 40);
		default:
			return make_color(105, 115, 130);
	}
}


rgb_color
tone_fill(Tone tone)
{
	bool dark = is_dark(ui_color(B_LIST_BACKGROUND_COLOR));
	switch (tone) {
		case TONE_GOOD:
			return dark ? make_color(30, 75, 45) : make_color(215, 240, 220);
		case TONE_WARNING:
			return dark ? make_color(90, 60, 15) : make_color(253, 232, 200);
		case TONE_BAD:
			return dark ? make_color(95, 35, 35) : make_color(250, 218, 218);
		default:
			return dark ? make_color(65, 68, 75) : make_color(230, 232, 236);
	}
}


rgb_color
tone_ink(Tone tone)
{
	bool dark = is_dark(ui_color(B_LIST_BACKGROUND_COLOR));
	switch (tone) {
		case TONE_GOOD:
			return dark ? make_color(150, 230, 170) : make_color(25, 110, 55);
		case TONE_WARNING:
			return dark ? make_color(255, 205, 130) : make_color(130, 70, 0);
		case TONE_BAD:
			return dark ? make_color(255, 170, 170) : make_color(165, 35, 35);
		default:
			return dark ? make_color(205, 208, 215) : make_color(70, 75, 85);
	}
}


// Between the text and the background: lightening the text colour would make
// it brighter than the normal text on a dark theme.
rgb_color
muted_text_color()
{
	return mix_color(ui_color(B_PANEL_TEXT_COLOR),
		ui_color(B_PANEL_BACKGROUND_COLOR), 0.33f);
}


rgb_color
card_color()
{
	return mix_color(ui_color(B_PANEL_BACKGROUND_COLOR),
		ui_color(B_DOCUMENT_BACKGROUND_COLOR), 0.65f);
}


rgb_color
card_border_color()
{
	return mix_color(ui_color(B_PANEL_BACKGROUND_COLOR),
		ui_color(B_PANEL_TEXT_COLOR), 0.18f);
}


rgb_color
receive_color()
{
	return is_dark(card_color()) ? make_color(120, 175, 235)
		: make_color(28, 95, 168);
}


rgb_color
send_color()
{
	return is_dark(card_color()) ? make_color(240, 165, 95)
		: make_color(178, 84, 0);
}


BString
format_bytes(int64 bytes)
{
	const char* const units[] = { "B", "KB", "MB", "GB", "TB" };
	double value = (double)bytes;
	int unit = 0;
	while (value >= 1024.0 && unit < 4) {
		value /= 1024.0;
		unit++;
	}
	BString text;
	text.SetToFormat(unit == 0 ? "%.0f %s" : "%.1f %s", value, units[unit]);
	return text;
}


BString
format_speed(float bytesPerSecond)
{
	return format_bytes((int64)bytesPerSecond) << "/s";
}


BString
format_duration(int64 seconds)
{
	if (seconds < 0)
		seconds = 0;
	BString text;
	if (seconds < 60)
		text.SetToFormat(B_TRANSLATE("%d s"), (int)seconds);
	else if (seconds < 3600)
		text.SetToFormat(B_TRANSLATE("%d min"), (int)(seconds / 60));
	else if (seconds < 86400) {
		text.SetToFormat(B_TRANSLATE("%d h %d min"), (int)(seconds / 3600),
			(int)(seconds % 3600 / 60));
	} else {
		text.SetToFormat(B_TRANSLATE("%d d %d h"), (int)(seconds / 86400),
			(int)(seconds % 86400 / 3600));
	}
	return text;
}
