# typed: true
# frozen_string_literal: true

cask "edamame-posture" do
  version "2.4.3"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"

  url "https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v#{version}/edamame-posture-macos-#{version}.pkg"
  name "EDAMAME Posture"
  desc "EDAMAME Security posture analysis and remediation CLI"
  homepage "https://github.com/edamametechnologies/edamame_posture_cli"

  pkg "edamame-posture-macos-#{version}.pkg"

  # launchctl/delete of the LaunchDaemon cover `edamame_posture install-service`;
  # the configuration file is kept. The script runs between the two: an AI agent
  # the kill switch quarantined runs again once the package is gone (an upgrade
  # quarantines it again when the service starts).
  uninstall launchctl: "com.edamametechnologies.edamame-posture",
            script:    {
              executable:   "/usr/local/bin/edamame_posture",
              args:         ["agent-quarantine-release-all"],
              sudo:         true,
              must_succeed: false,
            },
            delete:    [
              "/Library/LaunchDaemons/com.edamametechnologies.edamame-posture.plist",
              "/usr/local/bin/edamame_posture",
              "/Library/Application Support/EDAMAME/EDAMAME-Posture/edamame_posture.app",
            ]

  zap delete: [
    "/Library/Application Support/EDAMAME/EDAMAME-Posture/service-enabled",
    "/Library/Application Support/EDAMAME/EDAMAME-Posture/edamame_posture.conf",
  ]

  caveats <<~EOS
    This package requires admin privileges to install.
    The package installs an app-like bundle with an embedded Endpoint Security
    provisioning profile and exposes /usr/local/bin/edamame_posture as a
    symlink into that bundle.

    To run it as a service that survives reboots (EDAMAME >= 2.0.2):
      sudo edamame_posture install-service
    then edit /Library/Application Support/EDAMAME/EDAMAME-Posture/edamame_posture.conf
    and restart it with:
      sudo launchctl kickstart -k system/com.edamametechnologies.edamame-posture

    The source code of EDAMAME Posture is licensed under the Apache License 2.0.
    The distributed binaries also contain the EDAMAME core, which is distributed
    under EDAMAME's terms: https://www.edamame.tech/terms-of-service/terms-of-service
  EOS
end
