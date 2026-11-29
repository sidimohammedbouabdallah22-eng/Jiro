package gateway

import (
	"slices"
	"time"
)

const (
	observationMinMinutes       = 30
	observationMinActiveMinutes = 10
	observationMinAttempts      = 100
	observationBurstSeconds     = 5
)

type trafficDistribution struct {
	Mean     float64   `json:"mean"`
	P95      uint64    `json:"p95"`
	BusyP95  uint64    `json:"busy_p95"`
	Peak     uint64    `json:"peak"`
	PeakFrom time.Time `json:"peak_from,omitzero"`
}

type trafficIntervalSummary struct {
	IntervalSeconds int                 `json:"interval_seconds"`
	Complete        int                 `json:"complete"`
	Active          int                 `json:"active"`
	Attempted       trafficDistribution `json:"attempted"`
	Admitted        trafficDistribution `json:"admitted"`
}

type trafficBurst struct {
	From            time.Time `json:"from"`
	DurationSeconds int       `json:"duration_seconds"`
	Attempted       uint64    `json:"attempted"`
	Admitted        uint64    `json:"admitted"`
}

type trafficCoverage struct {
	CompletedMinutes  int    `json:"completed_minutes"`
	ActiveMinutes     int    `json:"active_minutes"`
	Attempted         uint64 `json:"attempted"`
	AdmissionRefusals uint64 `json:"admission_refusals"`
	Short             bool   `json:"short"`
	Sparse            bool   `json:"sparse"`
}

type trafficSummary struct {
	Intervals [3]trafficIntervalSummary `json:"intervals"`
	Burst     *trafficBurst             `json:"burst,omitempty"`
	Coverage  trafficCoverage           `json:"coverage"`
}

// The newest interval can be partial. Summaries use complete intervals only,
// including quiet intervals within the retained window.
func completeTrafficSamples(samples []trafficSample) []trafficSample {
	return samples[:max(0, len(samples)-1)]
}

func summarizeTraffic(snapshot trafficObservationSnapshot) trafficSummary {
	seconds := completeTrafficSamples(snapshot.Seconds)
	minutes := completeTrafficSamples(snapshot.Minutes)
	hours := completeTrafficSamples(snapshot.Hours)
	minuteStats, minuteAttempts := summarizeTrafficIntervals(minutes, 60)
	secondStats, _ := summarizeTrafficIntervals(seconds, 1)
	hourStats, _ := summarizeTrafficIntervals(hours, 3600)
	totals := snapshot.Totals
	return trafficSummary{
		Intervals: [3]trafficIntervalSummary{secondStats, minuteStats, hourStats},
		Burst:     busiestTrafficBurst(seconds),
		Coverage: trafficCoverage{
			CompletedMinutes:  minuteStats.Complete,
			ActiveMinutes:     minuteStats.Active,
			Attempted:         minuteAttempts,
			AdmissionRefusals: totals.RateRefused + totals.TrackingRefused + totals.CapacityRefused,
			Short:             minuteStats.Complete < observationMinMinutes,
			Sparse:            minuteStats.Active < observationMinActiveMinutes || minuteAttempts < observationMinAttempts,
		},
	}
}

func summarizeTrafficIntervals(samples []trafficSample, width int) (trafficIntervalSummary, uint64) {
	summary := trafficIntervalSummary{IntervalSeconds: width, Complete: len(samples)}
	if len(samples) == 0 {
		return summary, 0
	}
	var attempts, admissions uint64
	attempted := make([]uint64, 0, len(samples))
	admitted := make([]uint64, 0, len(samples))
	busyAdmitted := make([]uint64, 0, len(samples))
	for _, sample := range samples {
		attempted = append(attempted, sample.Attempted)
		admitted = append(admitted, sample.Admitted)
		attempts += sample.Attempted
		admissions += sample.Admitted
		if sample.Attempted > 0 {
			summary.Active++
			busyAdmitted = append(busyAdmitted, sample.Admitted)
		}
		if sample.Attempted > summary.Attempted.Peak {
			summary.Attempted.Peak, summary.Attempted.PeakFrom = sample.Attempted, sample.From
		}
		if sample.Admitted > summary.Admitted.Peak {
			summary.Admitted.Peak, summary.Admitted.PeakFrom = sample.Admitted, sample.From
		}
	}
	slices.Sort(attempted)
	slices.Sort(admitted)
	summary.Attempted.Mean = float64(attempts) / float64(len(samples))
	summary.Admitted.Mean = float64(admissions) / float64(len(samples))
	summary.Attempted.P95, summary.Admitted.P95 = percentile95(attempted), percentile95(admitted)
	slices.Sort(busyAdmitted)
	summary.Attempted.BusyP95 = percentile95(attempted[len(samples)-summary.Active:])
	summary.Admitted.BusyP95 = percentile95(busyAdmitted)
	return summary, attempts
}

func percentile95(sorted []uint64) uint64 {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[(95*len(sorted)+99)/100-1]
}

func busiestTrafficBurst(seconds []trafficSample) *trafficBurst {
	if len(seconds) < observationBurstSeconds {
		return nil
	}
	var attempts, admissions uint64
	var best trafficBurst
	for i, second := range seconds {
		attempts += second.Attempted
		admissions += second.Admitted
		if i >= observationBurstSeconds {
			attempts -= seconds[i-observationBurstSeconds].Attempted
			admissions -= seconds[i-observationBurstSeconds].Admitted
		}
		if i+1 >= observationBurstSeconds && attempts > best.Attempted {
			best = trafficBurst{
				From: seconds[i+1-observationBurstSeconds].From, DurationSeconds: observationBurstSeconds,
				Attempted: attempts, Admitted: admissions,
			}
		}
	}
	if best.Attempted == 0 {
		return nil
	}
	return &best
}
