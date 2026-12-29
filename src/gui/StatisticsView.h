/*
 * Copyright 2026 atomozero. All rights reserved.
 * Distributed under the terms of the MIT License.
 */
#ifndef STATISTICS_VIEW_H
#define STATISTICS_VIEW_H


#include <String.h>
#include <View.h>

#include <vector>

#include "SessionStatus.h"
#include "VPNStats.h"

class BColumnListView;
class BMessage;
class BStringView;
class SpeedGraph;
class StatTile;


static const uint32 kMsgCopyReport = 'svCp';


// The "Statistics" tab: figures and speed of the session, and what happened.
class StatisticsView : public BView {
public:
								StatisticsView();

			void				SetStatus(const SessionStatus& status);
			void				SetStats(const VPNStats& stats);
	// Takes a kMsgEvents.
			void				AddEvents(const BMessage& message);
	// Something the window itself has to say.
			void				AddNote(const char* text);
	// Once a second.
			void				Tick();

	// The state and the events in English, without addresses, names of
	// connections or positions.
			BString				Report() const;

private:
			struct Event {
				int32			type;		// VPNEvent, or -1 for a note
				int64			time;
				BString			text;
			};

			void				_Add(const Event& event);
			void				_UpdateTiles();
			BString				_Scrub(const BString& text) const;

			SessionStatus		fStatus;
			VPNStats			fStats;
			std::vector<Event>	fEvents;
			std::vector<BString> fSecrets;	// servers and names seen

			int64				fLastIn;
			int64				fLastOut;
			bigtime_t			fLastStats;
			float				fRateIn;
			float				fRateOut;
			int64				fLastRemoved;

			StatTile*			fReceivedTile;
			StatTile*			fSentTile;
			StatTile*			fTimeTile;
			StatTile*			fRoutesTile;
			SpeedGraph*			fGraph;
			BStringView*		fServer;
			BStringView*		fTunnelIP;
			BStringView*		fNetwork;
			BColumnListView*	fList;
};


#endif	// STATISTICS_VIEW_H
