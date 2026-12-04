package backup

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// JalaliToGregorian converts a Shamsi (Jalali) year/month/day into UTC midnight Gregorian time.
func JalaliToGregorian(jy, jm, jd int) (time.Time, error) {
	if jy < 1300 || jy > 1500 || jm < 1 || jm > 12 || jd < 1 || jd > 31 {
		return time.Time{}, fmt.Errorf("invalid jalali date %04d/%02d/%02d", jy, jm, jd)
	}
	jy += 1595
	days := -355668 + (365 * jy) + ((jy / 33) * 8) + (((jy % 33) + 3) / 4) + jd
	if jm < 7 {
		days += (jm - 1) * 31
	} else {
		days += ((jm - 7) * 30) + 186
	}
	gy := 400 * (days / 146097)
	days %= 146097
	if days > 36524 {
		days--
		gy += 100 * (days / 36524)
		days %= 36524
		if days >= 365 {
			days++
		}
	}
	gy += 4 * (days / 1461)
	days %= 1461
	if days > 365 {
		gy += (days - 1) / 365
		days = (days - 1) % 365
	}
	gd := days + 1
	salA := []int{0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	if (gy%4 == 0 && gy%100 != 0) || (gy%400 == 0) {
		salA[2] = 29
	}
	gm := 1
	for gm <= 12 && gd > salA[gm] {
		gd -= salA[gm]
		gm++
	}
	return time.Date(gy, time.Month(gm), gd, 0, 0, 0, 0, time.UTC), nil
}

// ParseJalaliDate accepts "YYYY/MM/DD" or "YYYY-MM-DD" (with ASCII or Persian digits).
func ParseJalaliDate(raw string) (time.Time, error) {
	s := normalizePersianDigits(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", "/")
	parts := strings.Split(s, "/")
	if len(parts) != 3 {
		return time.Time{}, errors.New("jalali date must be YYYY/MM/DD")
	}
	jy, err1 := strconv.Atoi(parts[0])
	jm, err2 := strconv.Atoi(parts[1])
	jd, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return time.Time{}, errors.New("invalid numeric jalali date")
	}
	return JalaliToGregorian(jy, jm, jd)
}

// ParseJalaliRange converts inclusive Jalali start/end dates into UTC [start 00:00:00, end 23:59:59].
func ParseJalaliRange(startStr, endStr string) (time.Time, time.Time, error) {
	start, err := ParseJalaliDate(startStr)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	endDay, err := ParseJalaliDate(endStr)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	end := endDay.Add(23*time.Hour + 59*time.Minute + 59*time.Second)
	if end.Before(start) {
		return time.Time{}, time.Time{}, errors.New("end date must be on or after start date")
	}
	return start, end, nil
}

func normalizePersianDigits(s string) string {
	r := strings.NewReplacer(
		"۰", "0", "۱", "1", "۲", "2", "۳", "3", "۴", "4",
		"۵", "5", "۶", "6", "۷", "7", "۸", "8", "۹", "9",
	)
	return r.Replace(s)
}
