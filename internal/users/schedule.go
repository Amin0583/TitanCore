package users

import (
	"time"

	"github.com/titancore/titancore/internal/db"
)

var weekdayKeys = map[time.Weekday]string{
	time.Saturday:  "sat",
	time.Sunday:    "sun",
	time.Monday:    "mon",
	time.Tuesday:   "tue",
	time.Wednesday: "wed",
	time.Thursday:  "thu",
	time.Friday:    "fri",
}

// IsAllowedBySchedule checks whether `now` falls inside the user's per-day allowed hours,
// including overnight spans carried over from the previous day (e.g., Saturday 22:00 - 06:00).
func IsAllowedBySchedule(sched db.UserSchedule, now time.Time) bool {
	if !sched.Enabled || len(sched.Days) == 0 {
		return true
	}
	curMin := now.Hour()*60 + now.Minute()

	// 1. Check today's window
	todayKey := weekdayKeys[now.Weekday()]
	if day, ok := sched.Days[todayKey]; ok && day.Enabled {
		startMin, ok1 := parseHHMM(day.StartHHMM)
		endMin, ok2 := parseHHMM(day.EndHHMM)
		if ok1 && ok2 {
			if startMin == endMin {
				return true
			}
			if startMin < endMin {
				if curMin >= startMin && curMin < endMin {
					return true
				}
			} else if curMin >= startMin {
				// Overnight start portion on today (e.g., 22:00 -> 23:59)
				return true
			}
		}
	}

	// 2. Check yesterday's overnight carry-over (e.g., yesterday 22:00 -> today 06:00)
	prevDay := now.Add(-24 * time.Hour).Weekday()
	prevKey := weekdayKeys[prevDay]
	if prev, ok := sched.Days[prevKey]; ok && prev.Enabled {
		startMin, ok1 := parseHHMM(prev.StartHHMM)
		endMin, ok2 := parseHHMM(prev.EndHHMM)
		if ok1 && ok2 && startMin > endMin && curMin < endMin {
			return true
		}
	}

	return false
}
