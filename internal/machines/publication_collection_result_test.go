package machines

import (
	"math"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

func TestPublicationCollectionResultAccountsForProtectors(t *testing.T) {
	for _, sweep := range []bool{false, true} {
		name := "pinned"
		if sweep {
			name = "sweep"
		}
		t.Run(name, func(t *testing.T) {
			c := maximalCollection(t, sweep)
			c.Plan.Protectors = c.Plan.Protectors[:2]
			c.Plan.Protectors[1].ManifestSHA256 = ""
			c.PlanSHA256 = planDigest(c.Plan)
			report := snapshotpublication.CollectionReport{
				PublicationID: c.PublicationID, Sweep: sweep, ManifestAbsenceChecked: true,
				ManifestSHA256: strings.Repeat("d", 64), ManifestDeleted: true,
				TargetChunks: 3, DeletedChunks: 2, RetainedSharedChunks: 1,
				ProtectorsRead: 1, ProtectorsAbsent: 1,
			}
			valid := func(r snapshotpublication.CollectionReport) bool {
				return (PublicationCollectionResult{PublicationID: c.PublicationID,
					TombstoneOperationID: c.TombstoneOperationID, PlanSHA256: c.PlanSHA256, Report: r}).ValidFor(c)
			}
			if !valid(report) {
				t.Fatal("missing unpinned protector should be allowed")
			}
			for name, change := range map[string]func(*snapshotpublication.CollectionReport){
				"unaccounted protector":    func(r *snapshotpublication.CollectionReport) { r.ProtectorsAbsent = 0 },
				"missing pinned protector": func(r *snapshotpublication.CollectionReport) { r.ProtectorsRead, r.ProtectorsAbsent = 0, 2 },
				"protector count overflow": func(r *snapshotpublication.CollectionReport) { r.ProtectorsRead = math.MaxInt },
				"chunk count overflow": func(r *snapshotpublication.CollectionReport) {
					r.DeletedChunks, r.TargetChunks = math.MaxInt, math.MinInt
				},
			} {
				bad := report
				change(&bad)
				if valid(bad) {
					t.Error("accepted", name)
				}
			}

			// A sweep can retain chunks solely on the strength of a foreign
			// manifest. No collector can retain a shared chunk without a reader.
			noRefs := c
			noRefs.Plan.Protectors = nil
			noRefs.PlanSHA256 = planDigest(noRefs.Plan)
			shared := PublicationCollectionResult{PublicationID: c.PublicationID,
				TombstoneOperationID: c.TombstoneOperationID, PlanSHA256: noRefs.PlanSHA256, Report: report}
			shared.Report.ProtectorsRead, shared.Report.ProtectorsAbsent = 0, 0
			if !noRefs.Valid() || shared.ValidFor(noRefs) {
				t.Fatal("shared chunk without a protector")
			}
			shared.Report.ForeignManifests = 1
			if shared.ValidFor(noRefs) != sweep {
				t.Fatal("only sweeps can honor foreign manifests")
			}

			absent := report
			absent.ManifestAbsentBefore, absent.ManifestDeleted = true, false
			if sweep {
				absent.ManifestSHA256 = ""
				if !valid(absent) {
					t.Fatal("sweep can collect orphans without a target manifest")
				}
				absent.ProtectorsRead = 0
				if valid(absent) {
					t.Fatal("orphan sweep skipped a pinned protector")
				}
				report.ForeignManifests = snapshotpublication.MaxSweepManifests - 2
				if !valid(report) {
					t.Fatal("exact sweep listing limit rejected")
				}
				report.ForeignManifests++
				if valid(report) {
					t.Fatal("sweep listing exceeded the bound including target and protector")
				}
			} else {
				if valid(absent) {
					t.Fatal("missing pinned target cannot yield chunk or protector counts")
				}
				absent.TargetChunks, absent.DeletedChunks, absent.RetainedSharedChunks = 0, 0, 0
				absent.ProtectorsRead, absent.ProtectorsAbsent = 0, 0
				if !valid(absent) {
					t.Fatal("lost completion retry must accept verified target absence")
				}
			}
		})
	}
}
