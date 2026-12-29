/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#include "Widgets.h"

#include <math.h>

#include <algorithm>

#include <Catalog.h>
#include <Font.h>
#include <LayoutUtils.h>
#include <Message.h>


#undef B_TRANSLATION_CONTEXT
#define B_TRANSLATION_CONTEXT "Statistics"


static const float kPad = 8;


BFont
small_font()
{
	BFont font(be_plain_font);
	font.SetSize(floorf(font.Size() * 0.92f));
	return font;
}


void
fit_text(const BFont& font, BString& text, float width)
{
	font.TruncateString(&text, B_TRUNCATE_END, std::max(0.0f, width));
}


std::vector<BString>
wrap_text(const BFont& font, const BString& text, float width, int32 maxLines)
{
	std::vector<BString> lines;
	BString rest(text);
	while (rest.Length() > 0) {
		BString part(rest);
		if (font.StringWidth(rest) > width
				&& (int32)lines.size() < maxLines - 1) {
			int32 fits = 0;
			for (int32 end = rest.FindFirst(' '); end > 0;
					end = rest.FindFirst(' ', end + 1)) {
				if (fits > 0 && font.StringWidth(rest, end) > width)
					break;
				fits = end;
			}
			if (fits > 0)
				part.SetTo(rest, fits);
		}
		rest.Remove(0, part.Length());
		rest.Trim();
		lines.push_back(part);
	}
	return lines;
}


BStringColumn*
text_column(const char* title, float width, alignment align)
{
	return new BStringColumn(title, width, 30, 800, B_TRUNCATE_END, align);
}


static void
draw_card(BView* view)
{
	BRect rect = view->Bounds().InsetByCopy(0.5f, 0.5f);
	view->SetHighColor(card_color());
	view->FillRoundRect(rect, 4, 4);
	view->SetHighColor(card_border_color());
	view->StrokeRoundRect(rect, 4, 4);
	view->SetLowColor(card_color());
}


// #pragma mark - BadgeField, BadgeColumn


BadgeField::BadgeField(const char* text, Tone tone)
	:
	BStringField(text),
	fTone(tone)
{
}


BadgeColumn::BadgeColumn(const char* title, float width, float minWidth,
	float maxWidth)
	:
	BStringColumn(title, width, minWidth, maxWidth, B_TRUNCATE_END)
{
}


void
BadgeColumn::DrawField(BField* field, BRect rect, BView* parent)
{
	BadgeField* badge = dynamic_cast<BadgeField*>(field);
	if (badge == NULL) {
		BStringColumn::DrawField(field, rect, parent);
		return;
	}
	font_height fh;
	parent->GetFontHeight(&fh);
	float textHeight = ceilf(fh.ascent + fh.descent);
	BRect pill(rect.left + 6, rect.top + (rect.Height() - textHeight) / 2 - 1,
		0, rect.top + (rect.Height() + textHeight) / 2 + 1);
	BString text(badge->String());
	parent->TruncateString(&text, B_TRUNCATE_END,
		std::max(0.0f, rect.Width() - 20));
	pill.right = pill.left + ceilf(parent->StringWidth(text)) + 12;

	parent->PushState();
	rgb_color fill = tone_fill(badge->GetTone());
	parent->SetHighColor(fill);
	parent->FillRoundRect(pill, 4, 4);
	parent->SetHighColor(tone_ink(badge->GetTone()));
	parent->SetLowColor(fill);
	parent->DrawString(text, BPoint(pill.left + 6, pill.top + 1 + fh.ascent));
	parent->PopState();
}


// #pragma mark - StatTile


StatTile::StatTile(const char* name, const char* caption)
	:
	BView(name, B_WILL_DRAW | B_FULL_UPDATE_ON_RESIZE),
	fCaption(caption),
	fValue("\xe2\x80\x94"),
	fNote()
{
	SetViewUIColor(B_PANEL_BACKGROUND_COLOR);
}


void
StatTile::Set(const char* value, const char* note)
{
	if (fValue == value && fNote == note)
		return;
	fValue = value;
	fNote = note;
	Invalidate();
}


float
StatTile::_Height() const
{
	font_height small;
	font_height big;
	small_font().GetHeight(&small);
	BFont bigFont(be_bold_font);
	bigFont.SetSize(bigFont.Size() * 1.5f);
	bigFont.GetHeight(&big);
	return 2 * kPad + 4 + 2 * ceilf(small.ascent + small.descent)
		+ ceilf(big.ascent + big.descent);
}


BSize
StatTile::MinSize()
{
	return BLayoutUtils::ComposeSize(ExplicitMinSize(), BSize(90, _Height()));
}


BSize
StatTile::MaxSize()
{
	return BLayoutUtils::ComposeSize(ExplicitMaxSize(),
		BSize(B_SIZE_UNLIMITED, _Height()));
}


BSize
StatTile::PreferredSize()
{
	return BLayoutUtils::ComposeSize(ExplicitPreferredSize(),
		BSize(150, _Height()));
}


void
StatTile::Draw(BRect)
{
	draw_card(this);

	BFont small = small_font();
	BFont big(be_bold_font);
	big.SetSize(big.Size() * 1.5f);
	font_height smallHeight;
	font_height bigHeight;
	small.GetHeight(&smallHeight);
	big.GetHeight(&bigHeight);
	float width = Bounds().Width() - 2 * kPad;
	float y = kPad + ceilf(smallHeight.ascent);

	SetFont(&small);
	SetHighColor(muted_text_color());
	BString text(fCaption);
	fit_text(small, text, width);
	DrawString(text, BPoint(kPad, y));

	y += ceilf(smallHeight.descent) + 2 + ceilf(bigHeight.ascent);
	SetFont(&big);
	SetHighColor(ui_color(B_PANEL_TEXT_COLOR));
	text = fValue;
	fit_text(big, text, width);
	DrawString(text, BPoint(kPad, y));

	y += ceilf(bigHeight.descent) + 2 + ceilf(smallHeight.ascent);
	SetFont(&small);
	SetHighColor(muted_text_color());
	text = fNote;
	fit_text(small, text, width);
	DrawString(text, BPoint(kPad, y));
}


// #pragma mark - SpeedGraph


SpeedGraph::SpeedGraph()
	:
	BView("speed", B_WILL_DRAW | B_FULL_UPDATE_ON_RESIZE),
	fCount(0),
	fHead(0)
{
	SetViewUIColor(B_PANEL_BACKGROUND_COLOR);
	SetExplicitMinSize(BSize(220, 110));
}


void
SpeedGraph::Add(float received, float sent)
{
	fReceived[fHead] = received;
	fSent[fHead] = sent;
	fHead = (fHead + 1) % kSamples;
	if (fCount < kSamples)
		fCount++;
	Invalidate();
}


void
SpeedGraph::Clear()
{
	fCount = 0;
	fHead = 0;
	Invalidate();
}


void
SpeedGraph::Draw(BRect)
{
	draw_card(this);

	BFont small = small_font();
	font_height fh;
	small.GetHeight(&fh);
	SetFont(&small);
	float y = kPad + ceilf(fh.ascent);
	SetHighColor(muted_text_color());
	BString title(B_TRANSLATE("Speed, last 2 minutes"));

	const char* receiving = B_TRANSLATE("Receiving");
	const char* sending = B_TRANSLATE("Sending");
	float gap = small.StringWidth("  ");
	float x = Bounds().right - kPad - small.StringWidth(sending);
	float left = x - 2 * gap - small.StringWidth(receiving);
	fit_text(small, title, left - 2 * kPad);
	DrawString(title, BPoint(kPad, y));
	SetHighColor(send_color());
	DrawString(sending, BPoint(x, y));
	SetHighColor(receive_color());
	DrawString(receiving, BPoint(left, y));

	BRect plot(kPad, y + ceilf(fh.descent) + 6, Bounds().right - kPad,
		Bounds().bottom - kPad);
	if (plot.Height() < 10 || plot.Width() < 10)
		return;

	// The scale never goes under 1 KB/s, so that the keepalives of an idle
	// tunnel don't look like traffic.
	float peak = 1024;
	for (int32 i = 0; i < fCount; i++)
		peak = std::max(peak, std::max(fReceived[i], fSent[i]));
	SetHighColor(muted_text_color());
	BString scale = format_speed(peak);
	DrawString(scale, BPoint(plot.left, plot.top + ceilf(fh.ascent)));

	SetHighColor(card_border_color());
	StrokeLine(plot.LeftBottom(), plot.RightBottom());
	if (fCount < 2)
		return;

	float step = plot.Width() / (kSamples - 1);
	const float* const series[] = { fReceived, fSent };
	const rgb_color colors[] = { receive_color(), send_color() };
	for (int32 s = 0; s < 2; s++) {
		BPoint points[kSamples + 2];
		for (int32 i = 0; i < fCount; i++) {
			int32 index = (fHead + kSamples - fCount + i) % kSamples;
			points[i].x = plot.left + (kSamples - fCount + i) * step;
			points[i].y = plot.bottom - series[s][index] / peak
				* plot.Height();
		}
		if (s == 0) {
			points[fCount] = BPoint(points[fCount - 1].x, plot.bottom);
			points[fCount + 1] = BPoint(points[0].x, plot.bottom);
			SetHighColor(mix_color(card_color(), colors[s], 0.22f));
			FillPolygon(points, fCount + 2);
		}
		SetHighColor(colors[s]);
		SetPenSize(1.5f);
		StrokePolygon(points, fCount, false);
		SetPenSize(1.0f);
	}
}


// #pragma mark - CheckView


static const float kMarkSize = 20;


CheckView::CheckView(const char* name)
	:
	BView(name, B_WILL_DRAW | B_FULL_UPDATE_ON_RESIZE),
	fTone(TONE_NEUTRAL),
	fTitle(),
	fText()
{
}


void
CheckView::Set(Tone tone, const char* title, const char* text)
{
	if (fTone == tone && fTitle == title && fText == text)
		return;
	fTone = tone;
	fTitle = title;
	fText = text;
	SetToolTip(text);
	Invalidate();
}


BSize
CheckView::MinSize()
{
	font_height bold;
	font_height small;
	be_bold_font->GetHeight(&bold);
	small_font().GetHeight(&small);
	return BLayoutUtils::ComposeSize(ExplicitMinSize(), BSize(110,
		ceilf(bold.ascent + bold.descent) + 2
			+ 3 * ceilf(small.ascent + small.descent)));
}


BSize
CheckView::MaxSize()
{
	return BLayoutUtils::ComposeSize(ExplicitMaxSize(),
		BSize(B_SIZE_UNLIMITED, MinSize().height));
}


BSize
CheckView::PreferredSize()
{
	return BLayoutUtils::ComposeSize(ExplicitPreferredSize(),
		BSize(180, MinSize().height));
}


void
CheckView::Draw(BRect)
{
	SetLowColor(card_color());
	FillRect(Bounds(), B_SOLID_LOW);

	BRect mark(0, 0, kMarkSize, kMarkSize);
	SetDrawingMode(B_OP_OVER);
	SetHighColor(tone_fill(fTone));
	FillEllipse(mark);
	SetHighColor(tone_ink(fTone));
	SetPenSize(2);
	switch (fTone) {
		case TONE_GOOD:
			StrokeLine(BPoint(5, 10), BPoint(9, 14));
			StrokeLine(BPoint(9, 14), BPoint(15, 6));
			break;
		case TONE_WARNING:
			StrokeLine(BPoint(10, 5), BPoint(10, 11));
			StrokeLine(BPoint(10, 15), BPoint(10, 15));
			break;
		case TONE_BAD:
			StrokeLine(BPoint(6, 6), BPoint(14, 14));
			StrokeLine(BPoint(14, 6), BPoint(6, 14));
			break;
		default:
			StrokeLine(BPoint(6, 10), BPoint(14, 10));
			break;
	}
	SetPenSize(1);

	float x = kMarkSize + 8;
	float width = Bounds().Width() - x;
	font_height fh;
	SetFont(be_bold_font);
	GetFontHeight(&fh);
	float y = ceilf(fh.ascent);
	SetHighColor(ui_color(B_PANEL_TEXT_COLOR));
	DrawString(fTitle, BPoint(x, y));
	y += ceilf(fh.descent) + 2;

	BFont small = small_font();
	SetFont(&small);
	small.GetHeight(&fh);
	SetHighColor(muted_text_color());

	std::vector<BString> lines = wrap_text(small, fText, width, 3);
	for (size_t i = 0; i < lines.size(); i++) {
		fit_text(small, lines[i], width);
		DrawString(lines[i], BPoint(x, y + ceilf(fh.ascent)));
		y += ceilf(fh.ascent + fh.descent);
	}
}


// #pragma mark - NoteView


NoteView::NoteView(const char* name, const char* text, Tone tone, float width)
	:
	BView(name, B_WILL_DRAW | B_FULL_UPDATE_ON_RESIZE),
	fTone(tone),
	fLines(wrap_text(small_font(), text, width - 2 * kPad, 20))
{
	SetViewUIColor(B_PANEL_BACKGROUND_COLOR);
	font_height fh;
	small_font().GetHeight(&fh);
	BSize size(width, 2 * kPad + fLines.size()
		* (ceilf(fh.ascent + fh.descent) + 2));
	SetExplicitMinSize(size);
	SetExplicitMaxSize(size);
}


void
NoteView::Draw(BRect)
{
	SetHighColor(tone_fill(fTone));
	SetLowColor(tone_fill(fTone));
	FillRoundRect(Bounds(), 4, 4);
	SetHighColor(tone_ink(fTone));
	BFont font = small_font();
	SetFont(&font);
	font_height fh;
	font.GetHeight(&fh);
	float y = kPad + ceilf(fh.ascent);
	for (size_t i = 0; i < fLines.size(); i++) {
		DrawString(fLines[i], BPoint(kPad, y));
		y += ceilf(fh.ascent + fh.descent) + 2;
	}
}


// #pragma mark - CardView


CardView::CardView(const char* name)
	:
	BView(name, B_WILL_DRAW | B_FULL_UPDATE_ON_RESIZE | B_SUPPORTS_LAYOUT)
{
	SetViewUIColor(B_PANEL_BACKGROUND_COLOR);
}


void
CardView::Draw(BRect)
{
	draw_card(this);
}


// Texts in here sit on the card, not on the panel. They take the colour of the
// panel when they are attached, so this comes after.
void
CardView::AllAttached()
{
	BView::AllAttached();
	for (BView* child = ChildAt(0); child != NULL;
			child = child->NextSibling()) {
		child->SetViewColor(card_color());
		child->SetLowColor(card_color());
	}
}


void
CardView::MessageReceived(BMessage* message)
{
	if (message->what == B_COLORS_UPDATED)
		CardView::AllAttached();
	BView::MessageReceived(message);
}
