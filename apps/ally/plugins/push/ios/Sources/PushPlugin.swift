// Faro Ally's iOS push plugin (docs/ALLY-APP-PLAN.md §7).
//
// One command, `token`, called from Rust only: get this phone's push
// address (the APNs device token), asking the person for permission to show
// notifications when `prompt` is set. The plugin shows nothing and handles
// no notification: iOS displays the relay's fixed sentence by itself.
//
// Tauri's app delegate (tao's `AppDelegate`, declared in Rust) has no
// remote-notification methods, and Tauri has no hook for them (its pull
// requests #11652 and tao #1015 are unmerged). So the two methods UIKit
// calls with the answer are added to that class at run time, the way
// Firebase's app-delegate swizzler does it.

import ObjectiveC
import Tauri
import UIKit
import UserNotifications

struct TokenArgs: Decodable {
  let prompt: Bool
}

enum TokenError: Error {
  case timedOut
}

/// Collects UIKit's answer to `registerForRemoteNotifications`. Main thread only.
final class TokenWaiter {
  static let shared = TokenWaiter()

  private var installed = false
  private var waiting: [(Result<Data, Error>) -> Void] = []

  /// Add the two delegate methods to the app delegate's class, once.
  func install() {
    guard !installed, let delegate = UIApplication.shared.delegate else { return }
    let cls: AnyClass = type(of: delegate)

    let registered: @convention(block) (AnyObject, UIApplication, Data) -> Void = { _, _, token in
      TokenWaiter.shared.finish(.success(token))
    }
    let failed: @convention(block) (AnyObject, UIApplication, NSError) -> Void = { _, _, error in
      TokenWaiter.shared.finish(.failure(error))
    }
    // `v@:@@`: returns nothing; takes self, the selector and two objects.
    class_addMethod(
      cls,
      #selector(
        UIApplicationDelegate.application(_:didRegisterForRemoteNotificationsWithDeviceToken:)),
      imp_implementationWithBlock(registered), "v@:@@")
    class_addMethod(
      cls,
      #selector(
        UIApplicationDelegate.application(_:didFailToRegisterForRemoteNotificationsWithError:)),
      imp_implementationWithBlock(failed), "v@:@@")

    // UIKit remembers which optional methods a delegate has when the
    // delegate is set. Setting it again makes it look once more.
    let app = UIApplication.shared
    app.delegate = nil
    app.delegate = delegate
    installed = true
  }

  func wait(seconds: TimeInterval, _ done: @escaping (Result<Data, Error>) -> Void) {
    waiting.append(done)
    DispatchQueue.main.asyncAfter(deadline: .now() + seconds) {
      // Still waiting after this long: the system never answered.
      if !self.waiting.isEmpty {
        self.finish(.failure(TokenError.timedOut))
      }
    }
  }

  func finish(_ result: Result<Data, Error>) {
    DispatchQueue.main.async {
      let all = self.waiting
      self.waiting = []
      for done in all {
        done(result)
      }
    }
  }
}

/// Which of Apple's push services the token belongs to: the app's own
/// `aps-environment`. A build from the App Store or TestFlight has no
/// embedded profile and is always `production`.
func apsEnvironment() -> String {
  #if targetEnvironment(simulator)
    return "sandbox"
  #else
    guard
      let path = Bundle.main.path(forResource: "embedded", ofType: "mobileprovision"),
      let data = FileManager.default.contents(atPath: path),
      // The profile is a signed envelope around a property list in plain text.
      let text = String(data: data, encoding: .isoLatin1),
      let key = text.range(of: "<key>aps-environment</key>"),
      let open = text.range(of: "<string>", range: key.upperBound..<text.endIndex),
      let close = text.range(of: "</string>", range: open.upperBound..<text.endIndex)
    else {
      return "production"
    }
    return text[open.upperBound..<close.lowerBound] == "development" ? "sandbox" : "production"
  #endif
}

class PushPlugin: Plugin {
  /// `{ prompt }` -> `{ token, environment }`, or a rejection whose message
  /// starts with `permission_denied` or `push_unavailable`.
  @objc public func token(_ invoke: Invoke) throws {
    let args = try invoke.parseArgs(TokenArgs.self)
    let center = UNUserNotificationCenter.current()
    center.getNotificationSettings { settings in
      switch settings.authorizationStatus {
      case .authorized, .provisional, .ephemeral:
        self.register(invoke)
      case .notDetermined:
        guard args.prompt else {
          invoke.reject("permission_denied")
          return
        }
        center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
          if granted {
            self.register(invoke)
          } else {
            invoke.reject("permission_denied")
          }
        }
      default:
        invoke.reject("permission_denied")
      }
    }
  }

  private func register(_ invoke: Invoke) {
    DispatchQueue.main.async {
      TokenWaiter.shared.install()
      TokenWaiter.shared.wait(seconds: 20) { result in
        switch result {
        case .success(let data):
          let hex = data.map { String(format: "%02x", $0) }.joined()
          invoke.resolve(["token": hex, "environment": apsEnvironment()])
        case .failure(let error):
          invoke.reject("push_unavailable: \(error.localizedDescription)")
        }
      }
      UIApplication.shared.registerForRemoteNotifications()
    }
  }
}

@_cdecl("init_plugin_faro_ally_push")
func initPlugin() -> Plugin {
  return PushPlugin()
}
