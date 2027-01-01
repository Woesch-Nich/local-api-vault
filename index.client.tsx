import type { PluginClientContext, PluginSidebarItemProps } from "@getpaseo/plugin/client";
import { SidebarRow } from "@getpaseo/plugin/client/ui";
import { ApprovalFooterCard } from "./client/approval-card";
import { VaultScreen } from "./client/vault-screen";

function VaultSidebarItem({ currentScreen, openScreen }: PluginSidebarItemProps) {
  return (
    <SidebarRow
      icon="KeyRound"
      label="API Vault"
      active={currentScreen?.screenId === "vault"}
      onPress={() => openScreen({ screenId: "vault" })}
    />
  );
}

export default function contribute(client: PluginClientContext) {
  client.addScreen({ id: "vault", title: "Local API Vault", Component: VaultScreen });
  client.addSidebarHeaderItem({ id: "vault", title: "API Vault", Component: VaultSidebarItem });
  client.addWorkspacePanel({
    id: "local-api-vault",
    title: "API Vault",
    icon: "KeyRound",
    locations: ["workspace", "explorer"],
    Component: VaultScreen,
  });
  client.addCommandCenterItem({
    id: "open-local-api-vault",
    title: "Open Local API Vault",
    icon: "KeyRound",
    context: "global",
    onSelect: (context) => {
      context.openScreen({ screenId: "vault" });
    },
  });
  if (client.addChatFooterItem) {
    client.addChatFooterItem({ id: "approval-card", Component: ApprovalFooterCard });
  }
  return () => {};
}
