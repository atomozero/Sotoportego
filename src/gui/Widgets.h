/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef WIDGETS_H
#define WIDGETS_H


#include <ColumnListView.h>
#include <ColumnTypes.h>
#include <String.h>
#include <View.h>

#include <vector>

#include "Theme.h"


// Shortens the text with an ellipsis so that it fits.
void fit_text(const BFont& font, BString& text, float width);
// Breaks the text at spaces into lines of at most this width. The last of
// `maxLines` holds all that is left.
std::vector<BString> wrap_text(const BFont& font, const BString& text,
	float width, int32 maxLines);
// A column of plain text.
BStringColumn* text_column(const char* title, float width,
	alignment align = B_ALIGN_LEFT);
// The font of notes and captions.
BFont small_font();


// A coloured label in a list, such as the state of a connection.
class BadgeField : public BStringField {
public:
								BadgeField(const char* text, Tone tone);

			Tone				GetTone() const { return fTone; }

private:
			Tone				fTone;
};


class BadgeColumn : public BStringColumn {
public:
								BadgeColumn(const char* title, float width,
									float minWidth, float maxWidth);

	virtual	void				DrawField(BField* field, BRect rect,
									BView* parent);
};


// One figure: caption, big value, a note under it.
class StatTile : public BView {
public:
								StatTile(const char* name, const char* caption);

			void				Set(const char* value, const char* note);

	virtual	BSize				MinSize();
	virtual	BSize				MaxSize();
	virtual	BSize				PreferredSize();
	virtual	void				Draw(BRect updateRect);

private:
			float				_Height() const;

			BString				fCaption;
			BString				fValue;
			BString				fNote;
};


// Bytes per second over the last two minutes, one sample a second.
class SpeedGraph : public BView {
public:
								SpeedGraph();

			void				Add(float received, float sent);
			void				Clear();

	virtual	void				Draw(BRect updateRect);

private:
	enum { kSamples = 120 };

			float				fReceived[kSamples];
			float				fSent[kSamples];
			int32				fCount;
			int32				fHead;
};


// A round mark, a title and one or two lines under it.
class CheckView : public BView {
public:
								CheckView(const char* name);

			void				Set(Tone tone, const char* title,
									const char* text);

	virtual	BSize				MinSize();
	virtual	BSize				MaxSize();
	virtual	BSize				PreferredSize();
	virtual	void				Draw(BRect updateRect);

private:
			Tone				fTone;
			BString				fTitle;
			BString				fText;
};


// A coloured note of a fixed width, as high as its text needs.
class NoteView : public BView {
public:
								NoteView(const char* name, const char* text,
									Tone tone, float width);

	virtual	void				Draw(BRect updateRect);

private:
			Tone				fTone;
			std::vector<BString> fLines;
};


// A box in the colour of the figures, to put views in.
class CardView : public BView {
public:
								CardView(const char* name);

	virtual	void				Draw(BRect updateRect);
	virtual	void				MessageReceived(BMessage* message);
	virtual	void				AllAttached();
};


#endif	// WIDGETS_H
