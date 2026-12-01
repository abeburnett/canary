// Native macOS SwiftUI live progress HUD + Verdict Sheet for SkillCanary.
// Zero third-party dependencies — builds with stock `swiftc -O`.
//
// Usage:
//   canary-prompt --session <dir> [--timeout 300]
//   canary-prompt --self-test
//
// Protocol (private 0700 session directory):
//   Input:  <dir>/state.json (atomically updated by Python)
//   Output: <dir>/result.json ({"approved": Bool, "typed": String, "trust_source": Bool, "cancelled": Bool})

import AppKit
import Foundation
import SwiftUI

struct StepItem: Codable, Identifiable {
    let id: String
    let label: String
    let status: String // pending | active | done | skipped
    let detail: String?
}

struct FlaggedLine: Codable, Identifiable {
    var id: String { "\(file):\(line):\(excerpt)" }
    let file: String
    let line: Int
    let risk: String
    let excerpt: String
    let context: String?
}

struct ReceiptPill: Codable, Identifiable {
    var id: String { "\(label):\(value)" }
    let label: String
    let value: String
    let ok: Bool
}

struct PromptState: Codable {
    let phase: String // "progress" | "decision" | "close"
    let title: String
    let subtitle: String
    let steps: [StepItem]?
    // Decision fields
    let tone: String? // "safe" | "capabilities" | "review" | "unsafe"
    let badge: String?
    let recommendation: String?
    let summary: String?
    let receipt: [ReceiptPill]?
    let capabilities: [String]?
    let risks: [String]?
    let flagged_lines: [FlaggedLine]?
    let source_label: String?
    let install_name: String?
    let hosts_label: String?
    let replacing_note: String?
    let yes_label: String?
    let confirm_phrase: String?
    let can_trust_source: Bool?
    let trust_source_label: String?
}

struct PromptResult: Codable {
    let approved: Bool
    let typed: String
    let trust_source: Bool
    let cancelled: Bool
    let timed_out: Bool
}

final class SessionModel: ObservableObject {
    @Published var state: PromptState
    @Published var typedConfirm: String = ""
    @Published var trustSource: Bool = false
    @Published var showEvidence: Bool = false

    let sessionDir: URL
    let timeoutSecs: TimeInterval
    private var timer: Timer?
    private let startedAt = Date()
    private var finished = false

    init(sessionDir: URL, timeoutSecs: TimeInterval) {
        self.sessionDir = sessionDir
        self.timeoutSecs = timeoutSecs
        self.state = PromptState(
            phase: "progress",
            title: "SkillCanary",
            subtitle: "Preparing isolated security check…",
            steps: [
                StepItem(id: "fetch", label: "Quarantining package", status: "active", detail: nil),
                StepItem(id: "scan", label: "Scanning raw UTF-8 & static rules", status: "pending", detail: nil),
                StepItem(id: "ai", label: "Running isolated zero-tool AI review", status: "pending", detail: nil),
            ],
            tone: nil, badge: nil, recommendation: nil, summary: nil, receipt: nil,
            capabilities: nil, risks: nil, flagged_lines: nil, source_label: nil,
            install_name: nil, hosts_label: nil, replacing_note: nil, yes_label: nil,
            confirm_phrase: nil, can_trust_source: nil, trust_source_label: nil
        )
        poll()
        timer = Timer.scheduledTimer(withTimeInterval: 0.15, repeats: true) { [weak self] _ in
            self?.poll()
        }
    }

    func poll() {
        if finished { return }
        if Date().timeIntervalSince(startedAt) > timeoutSecs {
            finish(PromptResult(approved: false, typed: "", trust_source: false, cancelled: false, timed_out: true))
            return
        }
        let stateFile = sessionDir.appendingPathComponent("state.json")
        guard let data = try? Data(contentsOf: stateFile),
              let decoded = try? JSONDecoder().decode(PromptState.self, from: data)
        else { return }
        if decoded.phase == "close" {
            finish(PromptResult(approved: false, typed: "", trust_source: false, cancelled: true, timed_out: false))
            return
        }
        let transitionedToDecision = (state.phase != "decision" && decoded.phase == "decision")
        state = decoded
        if transitionedToDecision {
            // Auto-expand flagged lines when unsafe so the user immediately sees why
            if decoded.tone == "unsafe" && !(decoded.flagged_lines?.isEmpty ?? true) {
                showEvidence = true
            }
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    var canApprove: Bool {
        guard let phrase = state.confirm_phrase, !phrase.isEmpty else { return true }
        return typedConfirm.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            == phrase.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    func approve() {
        guard canApprove else { return }
        finish(PromptResult(
            approved: true,
            typed: typedConfirm.trimmingCharacters(in: .whitespacesAndNewlines),
            trust_source: trustSource,
            cancelled: false,
            timed_out: false
        ))
    }

    func cancel() {
        finish(PromptResult(approved: false, typed: "", trust_source: false, cancelled: true, timed_out: false))
    }

    private func finish(_ res: PromptResult) {
        guard !finished else { return }
        finished = true
        timer?.invalidate()
        let out = sessionDir.appendingPathComponent("result.json")
        let tmp = sessionDir.appendingPathComponent("result.json.tmp.\(ProcessInfo.processInfo.processIdentifier)")
        if let data = try? JSONEncoder().encode(res) {
            do {
                try data.write(to: tmp, options: .withoutOverwriting)
                if Darwin.rename(tmp.path, out.path) != 0 {
                    try? FileManager.default.removeItem(at: tmp)
                }
            } catch {
                try? FileManager.default.removeItem(at: tmp)
            }
        }
        DispatchQueue.main.async {
            NSApp.terminate(nil)
        }
    }
}

struct CanarySheetView: View {
    @ObservedObject var model: SessionModel

    private var accentColor: Color {
        switch model.state.tone {
        case "safe": return Color(nsColor: .systemGreen)
        case "capabilities": return Color(nsColor: .systemBlue)
        case "review": return Color(nsColor: .systemOrange)
        case "unsafe": return Color(nsColor: .systemRed)
        default: return Color(nsColor: .controlAccentColor)
        }
    }

    private var headerIcon: String {
        switch model.state.tone {
        case "safe": return "checkmark.shield.fill"
        case "capabilities": return "wrench.and.screwdriver.fill"
        case "review": return "exclamationmark.shield.fill"
        case "unsafe": return "xmark.shield.fill"
        default: return "shield.lefthalf.filled"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            // Top Header
            HStack(spacing: 12) {
                Image(systemName: headerIcon)
                    .font(.system(size: 30, weight: .semibold))
                    .foregroundColor(accentColor)
                    .frame(width: 38, height: 38)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 8) {
                        Text(model.state.title)
                            .font(.system(size: 16, weight: .semibold))
                        if let badge = model.state.badge, !badge.isEmpty {
                            Text(badge)
                                .font(.system(size: 11, weight: .semibold))
                                .padding(.horizontal, 8)
                                .padding(.vertical, 2)
                                .background(accentColor.opacity(0.16))
                                .foregroundColor(accentColor)
                                .cornerRadius(6)
                        }
                    }
                    Text(model.state.subtitle)
                        .font(.system(size: 12))
                        .foregroundColor(.secondary)
                        .lineLimit(2)
                }
                Spacer()
            }

            Divider()

            if model.state.phase == "progress" {
                progressBody
            } else {
                decisionBody
            }
        }
        .padding(18)
        .frame(width: 540)
    }

    private var progressBody: some View {
        VStack(alignment: .leading, spacing: 12) {
            ForEach(model.state.steps ?? []) { step in
                HStack(alignment: .top, spacing: 10) {
                    Group {
                        if step.status == "done" {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundColor(.green)
                        } else if step.status == "active" {
                            ProgressView()
                                .scaleEffect(0.6)
                                .frame(width: 16, height: 16)
                        } else {
                            Image(systemName: "circle")
                                .foregroundColor(.secondary.opacity(0.5))
                        }
                    }
                    .frame(width: 18, height: 18)

                    VStack(alignment: .leading, spacing: 2) {
                        Text(step.label)
                            .font(.system(size: 13, weight: step.status == "active" ? .semibold : .regular))
                            .foregroundColor(step.status == "pending" ? .secondary : .primary)
                        if let detail = step.detail, !detail.isEmpty {
                            Text(detail)
                                .font(.system(size: 11))
                                .foregroundColor(.secondary)
                        }
                    }
                }
            }

            Text("Your coding agent cannot read this skill until you approve it.")
                .font(.system(size: 11))
                .foregroundColor(.secondary)
                .padding(.top, 4)

            HStack {
                Spacer()
                Button("Cancel") { model.cancel() }
                    .keyboardShortcut(.cancelAction)
            }
        }
    }

    private var decisionBody: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Concrete security receipt strip
            if let pills = model.state.receipt, !pills.isEmpty {
                HStack(spacing: 8) {
                    ForEach(pills) { pill in
                        HStack(spacing: 4) {
                            Image(systemName: pill.ok ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                                .font(.system(size: 10))
                                .foregroundColor(pill.ok ? .green : .orange)
                            Text("\(pill.label): \(pill.value)")
                                .font(.system(size: 11, weight: .medium))
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(Color(nsColor: .controlBackgroundColor))
                        .cornerRadius(6)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
            }

            // Recommendation line
            if let rec = model.state.recommendation, !rec.isEmpty {
                Text(rec)
                    .font(.system(size: 13, weight: .medium))
                    .fixedSize(horizontal: false, vertical: true)
            }

            // Isolated AI summary ("What this skill does")
            if let summary = model.state.summary, !summary.isEmpty {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Isolated review summary")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(.secondary)
                        .textCase(.uppercase)
                    Text(summary)
                        .font(.system(size: 12))
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(nsColor: .controlBackgroundColor))
                .cornerRadius(8)
            }

            // Capabilities
            if let caps = model.state.capabilities, !caps.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Capabilities")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(.secondary)
                    ForEach(caps, id: \.self) { cap in
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "bolt.fill")
                                .font(.system(size: 10))
                                .foregroundColor(.blue)
                                .padding(.top, 2)
                            Text(cap)
                                .font(.system(size: 12))
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            } else if model.state.tone == "safe" {
                HStack(spacing: 6) {
                    Image(systemName: "doc.text.fill")
                        .font(.system(size: 11))
                        .foregroundColor(.green)
                    Text("Markdown instructions only — no scripts, hooks, or tool servers.")
                        .font(.system(size: 12))
                        .foregroundColor(.secondary)
                }
            }

            // Risks
            if let risks = model.state.risks, !risks.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("What SkillCanary flagged")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(accentColor)
                    ForEach(risks, id: \.self) { risk in
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 10))
                                .foregroundColor(accentColor)
                                .padding(.top, 2)
                            Text(risk)
                                .font(.system(size: 12))
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }

            // Inline expandable flagged lines (no need to Cancel & jump to terminal!)
            if let lines = model.state.flagged_lines, !lines.isEmpty {
                DisclosureGroup(
                    isExpanded: $model.showEvidence,
                    content: {
                        ScrollView {
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(lines) { item in
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("\(item.file):\(item.line)" + (item.context.map { " (\($0))" } ?? ""))
                                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                            .foregroundColor(.secondary)
                                        Text(item.excerpt)
                                            .font(.system(size: 11, design: .monospaced))
                                            .textSelection(.enabled)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                    .padding(6)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(Color(nsColor: .textBackgroundColor))
                                    .cornerRadius(4)
                                }
                            }
                            .padding(.top, 4)
                        }
                        .frame(maxHeight: 150)
                    },
                    label: {
                        Text("Inspect flagged lines (\(lines.count)) — untrusted text from package")
                            .font(.system(size: 11, weight: .semibold))
                    }
                )
            }

            // Metadata footer
            VStack(alignment: .leading, spacing: 2) {
                if let src = model.state.source_label {
                    Text("Source: \(src)")
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                }
                if let name = model.state.install_name, let hosts = model.state.hosts_label {
                    Text("Installs \"\(name)\" into \(hosts)")
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                }
                if let rep = model.state.replacing_note, !rep.isEmpty {
                    Text(rep)
                        .font(.system(size: 11))
                        .foregroundColor(.orange)
                }
            }

            // Optional trust-source toggle (only on verified clean instructions-only GitHub skills)
            if model.state.can_trust_source == true, let label = model.state.trust_source_label {
                Toggle(isOn: $model.trustSource) {
                    Text(label)
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                }
                .toggleStyle(.checkbox)
            }

            // Typed confirmation for UNSAFE override
            if let phrase = model.state.confirm_phrase, !phrase.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Type \"\(phrase)\" to install anyway:")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(.red)
                    TextField(phrase, text: $model.typedConfirm)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 12, design: .monospaced))
                }
            }

            Divider()

            // Action buttons
            HStack {
                Spacer()
                let isCaution = (model.state.tone == "review" || model.state.tone == "unsafe")
                if isCaution {
                    Button(model.state.yes_label ?? "Install anyway") { model.approve() }
                        .disabled(!model.canApprove)
                    Button("Cancel") { model.cancel() }
                        .keyboardShortcut(.defaultAction)
                } else {
                    Button("Cancel") { model.cancel() }
                        .keyboardShortcut(.cancelAction)
                    Button(model.state.yes_label ?? "Install") { model.approve() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(!model.canApprove)
                }
            }
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    let model: SessionModel
    var window: NSWindow?

    init(model: SessionModel) {
        self.model = model
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let contentView = CanarySheetView(model: model)
        let hosting = NSHostingView(rootView: contentView)
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 540, height: 260),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        win.title = "SkillCanary"
        win.isReleasedWhenClosed = false
        win.level = .floating
        win.delegate = self
        win.contentView = hosting
        win.center()
        win.makeKeyAndOrderFront(nil)
        self.window = win
        NSApp.activate(ignoringOtherApps: true)
    }

    func windowWillClose(_ notification: Notification) {
        model.cancel()
    }
}

// Entry point
let args = CommandLine.arguments
if args.contains("--self-test") {
    print("canary-prompt: ok")
    exit(0)
}

guard let sIdx = args.firstIndex(of: "--session"), sIdx + 1 < args.count else {
    fputs("usage: canary-prompt --session <dir> [--timeout <seconds>]\n", stderr)
    exit(2)
}

let sessionURL = URL(fileURLWithPath: args[sIdx + 1], isDirectory: true)
var timeoutSecs: TimeInterval = 300
if let tIdx = args.firstIndex(of: "--timeout"), tIdx + 1 < args.count,
   let parsed = TimeInterval(args[tIdx + 1]) {
    timeoutSecs = parsed
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let model = SessionModel(sessionDir: sessionURL, timeoutSecs: timeoutSecs)
let delegate = AppDelegate(model: model)
app.delegate = delegate
app.run()
