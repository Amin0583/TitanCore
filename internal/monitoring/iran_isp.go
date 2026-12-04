package monitoring

import (
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/db"
)

// All 13 Iranian & Foreign ISP categories specified in SPEC.md §9.
var KnownISPs = []string{
	"MCI",
	"Irancell",
	"Rightel",
	"TCI",
	"Shatel",
	"Asiatech",
	"MobinNet",
	"ParsOnline",
	"HiWeb",
	"Respina",
	"Afranet",
	"Pishgaman",
	"Foreign",
}

var mobileISPs = map[string]bool{
	"MCI":      true,
	"Irancell": true,
	"Rightel":  true,
}

var homeFixedISPs = map[string]bool{
	"TCI":        true,
	"Shatel":     true,
	"Asiatech":   true,
	"MobinNet":   true,
	"ParsOnline": true,
	"HiWeb":      true,
	"Respina":    true,
	"Afranet":    true,
	"Pishgaman":  true,
}

// IranProvince defines one of the 31 provinces of Iran for the Choropleth/Hex map.
type IranProvince struct {
	Code           string `json:"code"`
	NameEN         string `json:"name_en"`
	NameFA         string `json:"name_fa"`
	DirectDevices  int    `json:"direct_devices"`
	InferredMobile int    `json:"inferred_mobile"`
	TotalDevices   int    `json:"total_devices"`
}

var all31IranProvinces = []struct {
	Code   string
	NameEN string
	NameFA string
}{
	{"IR-07", "Tehran", "تهران"},
	{"IR-32", "Alborz", "البرز"},
	{"IR-04", "Isfahan", "اصفهان"},
	{"IR-14", "Fars", "فارس"},
	{"IR-30", "Khorasan Razavi", "خراسان رضوی"},
	{"IR-01", "East Azerbaijan", "آذربایجان شرقی"},
	{"IR-02", "West Azerbaijan", "آذربایجان غربی"},
	{"IR-21", "Mazandaran", "مازندران"},
	{"IR-19", "Gilan", "گیلان"},
	{"IR-10", "Khuzestan", "خوزستان"},
	{"IR-15", "Kerman", "کرمان"},
	{"IR-17", "Kermanshah", "کرمانشاه"},
	{"IR-26", "Qom", "قم"},
	{"IR-25", "Yazd", "یزد"},
	{"IR-23", "Hormozgan", "هرمزگان"},
	{"IR-13", "Sistan & Baluchestan", "سیستان و بلوچستان"},
	{"IR-27", "Golestan", "گلستان"},
	{"IR-22", "Markazi", "مرکزی"},
	{"IR-24", "Hamedan", "همدان"},
	{"IR-20", "Lorestan", "لرستان"},
	{"IR-16", "Kurdestan", "کردستان"},
	{"IR-03", "Ardabil", "اردبیل"},
	{"IR-28", "Qazvin", "قزوین"},
	{"IR-11", "Zanjan", "زنجان"},
	{"IR-06", "Bushehr", "بوشهر"},
	{"IR-08", "Chaharmahal & Bakhtiari", "چهارمحال و بختیاری"},
	{"IR-18", "Kohgiluyeh & Boyer-Ahmad", "کهگیلویه و بویراحمد"},
	{"IR-05", "Ilam", "ایلام"},
	{"IR-31", "North Khorasan", "خراسان شمالی"},
	{"IR-29", "South Khorasan", "خراسان جنوبی"},
	{"IR-12", "Semnan", "سمنان"},
}

// NormalizeIranISP maps ASN/provider strings to the canonical 13 ISP labels.
func NormalizeIranISP(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(s, "mci") || strings.Contains(s, "hamrah") || strings.Contains(s, "mobile communication company"):
		return "MCI"
	case strings.Contains(s, "irancell") || strings.Contains(s, "mtn"):
		return "Irancell"
	case strings.Contains(s, "rightel"):
		return "Rightel"
	case strings.Contains(s, "tci") || strings.Contains(s, "telecommunication company") || strings.Contains(s, "mokhaberat"):
		return "TCI"
	case strings.Contains(s, "shatel"):
		return "Shatel"
	case strings.Contains(s, "asiatech"):
		return "Asiatech"
	case strings.Contains(s, "mobinnet"):
		return "MobinNet"
	case strings.Contains(s, "parsonline") || strings.Contains(s, "pars online"):
		return "ParsOnline"
	case strings.Contains(s, "hiweb"):
		return "HiWeb"
	case strings.Contains(s, "respina"):
		return "Respina"
	case strings.Contains(s, "afranet"):
		return "Afranet"
	case strings.Contains(s, "pishgaman"):
		return "Pishgaman"
	default:
		if s == "" {
			return "Foreign"
		}
		return "Foreign"
	}
}

// ISPQualityMetric holds aggregated latency, loss, protocol mix, and status per ISP.
type ISPQualityMetric struct {
	ISP           string   `json:"isp"`
	DeviceCount   int      `json:"device_count"`
	Protocols     []string `json:"protocols"`
	MedianPingMS  int      `json:"median_ping_ms"`
	P95PingMS     int      `json:"p95_ping_ms"`
	PacketLossPct float64  `json:"packet_loss_pct"`
	Status        string   `json:"status"` // Good, Medium, Poor
}

// ComputeISPQuality aggregates devices + connection telemetry across all 13 ISP buckets.
func ComputeISPQuality(devices []db.UserDevice, connLogs []db.ConnectionLog, pingByDevice map[string]int) []ISPQualityMetric {
	type bucket struct {
		devices   int
		protos    map[string]struct{}
		pings     []int
		lossCount int
		totalEvts int
	}
	buckets := make(map[string]*bucket, len(KnownISPs))
	for _, name := range KnownISPs {
		buckets[name] = &bucket{protos: map[string]struct{}{}}
	}

	for _, d := range devices {
		isp := NormalizeIranISP(d.ISP)
		b := buckets[isp]
		b.devices++
		if d.Protocol != "" {
			b.protos[d.Protocol] = struct{}{}
		}
		b.totalEvts++
		if d.RXBytes == 0 && d.TXBytes == 0 && d.IsOnline {
			b.lossCount++
		}
		if p, ok := pingByDevice[d.ID.String()]; ok && p > 0 {
			b.pings = append(b.pings, p)
		} else if p2, ok := pingByDevice[isp]; ok && p2 > 0 {
			b.pings = append(b.pings, p2)
		}
	}
	for _, cl := range connLogs {
		if cl.ISP == "" {
			continue
		}
		isp := NormalizeIranISP(cl.ISP)
		b := buckets[isp]
		b.totalEvts++
		if cl.Event == "rejected" || cl.Event == "kicked" {
			b.lossCount++
		}
		if cl.Protocol != "" {
			b.protos[cl.Protocol] = struct{}{}
		}
	}

	out := make([]ISPQualityMetric, 0, len(KnownISPs))
	for _, name := range KnownISPs {
		b := buckets[name]
		protos := make([]string, 0, len(b.protos))
		for p := range b.protos {
			protos = append(protos, p)
		}
		sort.Strings(protos)

		med, p95 := percentilePing(b.pings)
		loss := 0.0
		if b.totalEvts > 0 {
			loss = float64(b.lossCount) * 100.0 / float64(b.totalEvts)
		}
		status := "Good"
		if loss >= 20 || p95 >= 350 {
			status = "Poor"
		} else if loss >= 5 || p95 >= 180 || med >= 140 {
			status = "Medium"
		}
		out = append(out, ISPQualityMetric{
			ISP:           name,
			DeviceCount:   b.devices,
			Protocols:     protos,
			MedianPingMS:  med,
			P95PingMS:     p95,
			PacketLossPct: loss,
			Status:        status,
		})
	}
	return out
}

func percentilePing(vals []int) (median, p95 int) {
	if len(vals) == 0 {
		return 0, 0
	}
	cp := make([]int, len(vals))
	copy(cp, vals)
	sort.Ints(cp)
	median = cp[len(cp)/2]
	idx95 := int(float64(len(cp)-1) * 0.95)
	p95 = cp[idx95]
	return median, p95
}

// ProvinceMapSummary returns all 31 provinces of Iran with mobile-to-home ISP province inference.
type ProvinceMapSummary struct {
	Provinces           []IranProvince `json:"provinces"`
	InferredMobileCount int            `json:"inferred_mobile_count"`
}

// BuildProvinceMap aggregates device counts by Iran province and infers home province for mobile devices.
func BuildProvinceMap(devices []db.UserDevice) ProvinceMapSummary {
	userHomeProv := map[uuid.UUID]string{}
	// First pass: capture authoritative non-mobile/home ISP province per user.
	for _, d := range devices {
		isp := NormalizeIranISP(d.ISP)
		prov := matchProvinceCode(d.Province)
		if prov != "" && homeFixedISPs[isp] {
			userHomeProv[d.UserID] = prov
		}
	}

	directCounts := map[string]int{}
	inferredCounts := map[string]int{}
	inferredTotal := 0

	for _, d := range devices {
		isp := NormalizeIranISP(d.ISP)
		prov := matchProvinceCode(d.Province)
		if mobileISPs[isp] {
			if homeProv, ok := userHomeProv[d.UserID]; ok && homeProv != "" && (prov == "" || prov == "IR-07") {
				inferredCounts[homeProv]++
				inferredTotal++
				continue
			}
		}
		if prov != "" {
			directCounts[prov]++
		}
	}

	out := make([]IranProvince, 0, len(all31IranProvinces))
	for _, p := range all31IranProvinces {
		dir := directCounts[p.Code]
		inf := inferredCounts[p.Code]
		out = append(out, IranProvince{
			Code:           p.Code,
			NameEN:         p.NameEN,
			NameFA:         p.NameFA,
			DirectDevices:  dir,
			InferredMobile: inf,
			TotalDevices:   dir + inf,
		})
	}
	return ProvinceMapSummary{
		Provinces:           out,
		InferredMobileCount: inferredTotal,
	}
}

func matchProvinceCode(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	for _, p := range all31IranProvinces {
		if strings.EqualFold(s, p.Code) || strings.Contains(s, strings.ToLower(p.NameEN)) || strings.Contains(raw, p.NameFA) {
			return p.Code
		}
	}
	return ""
}
