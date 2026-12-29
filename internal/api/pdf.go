package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mirwaf/internal/ai"
)

// handleReportPDF mengekspor laporan agen ke PDF sederhana (tanpa dependensi).
func (s *Server) handleReportPDF(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	report, err := s.store.GetReport(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "laporan tidak ditemukan")
		return
	}
	var content ai.ReportContent
	_ = json.Unmarshal([]byte(report.ContentJSON), &content)

	var lines []string
	lines = append(lines, "MirWAF Security Report")
	lines = append(lines, "Generated: "+report.CreatedAt.Format("2006-01-02 15:04 MST"))
	lines = append(lines, "Kind: "+report.Kind+"   Severity: "+report.Severity)
	lines = append(lines, "Title: "+report.Title)
	lines = append(lines, "")
	if content.Narrative != "" {
		lines = append(lines, "NARRATIVE")
		lines = append(lines, strings.Split(content.Narrative, "\n")...)
		lines = append(lines, "")
	}
	if len(content.Findings) > 0 {
		lines = append(lines, "FINDINGS")
		for _, f := range content.Findings {
			lines = append(lines, fmt.Sprintf("- [%s] %s", f.Severity, f.Title))
			if f.Evidence != "" {
				lines = append(lines, "  "+f.Evidence)
			}
		}
		lines = append(lines, "")
	}
	m := content.Metrics
	lines = append(lines, fmt.Sprintf("METRICS  total=%d blocked=%d 5xx=%d p95=%dms",
		m.Total, m.Blocked, m.ByClass["5xx"], m.Latency.P95))
	if len(content.Actions) > 0 {
		lines = append(lines, "")
		lines = append(lines, "PROPOSED ACTIONS")
		for _, a := range content.Actions {
			lines = append(lines, fmt.Sprintf("- (%s) %s", a.Kind, a.Title))
		}
	}

	data := buildSimplePDF(lines)
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="mirwaf-report-`+strconv.FormatInt(id, 10)+`.pdf"`)
	_, _ = w.Write(data)
}

// buildSimplePDF membuat PDF 1 halaman (tanpa library) dengan teks baris.
func buildSimplePDF(lines []string) []byte {
	esc := func(s string) string {
		s = strings.ReplaceAll(s, `\`, `\\`)
		s = strings.ReplaceAll(s, "(", `\(`)
		s = strings.ReplaceAll(s, ")", `\)`)
		// PDF WinAnsi tidak mendukung non-ASCII; ganti dengan '?'.
		var b strings.Builder
		for _, r := range s {
			if r < 32 || r > 126 {
				b.WriteByte('?')
			} else {
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	// Bagi baris panjang agar muat lebar A4 (sekitar 90 karakter).
	var wrapped []string
	for _, ln := range lines {
		for len(ln) > 90 {
			wrapped = append(wrapped, ln[:90])
			ln = ln[90:]
		}
		wrapped = append(wrapped, ln)
	}
	var content strings.Builder
	content.WriteString("BT /F1 10 Tf 40 800 Td 12 TL\n")
	for _, ln := range wrapped {
		content.WriteString("(" + esc(ln) + ") Tj T*\n")
	}
	content.WriteString("ET\n")
	stream := content.String()

	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	offsets := []int{}
	writeObj := func(n int, body string) {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", n, body)
	}
	writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	writeObj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	writeObj(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>")
	writeObj(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	writeObj(5, fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(stream), stream))
	xref := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", len(offsets)+1)
	buf.WriteString("0000000000 65535 f \n")
	for _, off := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	return buf.Bytes()
}

var _ = time.Now
