package main

import (
	"embed"
	"fmt"
)

// A single binary travels without its repository, so the license and the
// notices for everything compiled or embedded into it travel inside it.
//
//go:embed LICENSE THIRD_PARTY_NOTICES.md third_party/*.txt
var licenseFS embed.FS

func licensesCmd() {
	for _, name := range []string{"LICENSE", "THIRD_PARTY_NOTICES.md"} {
		b, _ := licenseFS.ReadFile(name)
		fmt.Printf("%s\n\n", b)
	}
}

// embeddedNotices is the license text for the two works every exported report
// carries inside it: the charting library and the typeface.
func embeddedNotices() string {
	uplot, _ := licenseFS.ReadFile("third_party/uplot-LICENSE.txt")
	font, _ := licenseFS.ReadFile("third_party/instrument-sans-OFL.txt")
	return fmt.Sprintf("This page embeds two third-party works.\n\nuPlot 1.6.31 (https://github.com/leeoniya/uPlot)\n\n%s\n\nInstrument Sans (https://github.com/Instrument/instrument-sans)\n\n%s", uplot, font)
}
