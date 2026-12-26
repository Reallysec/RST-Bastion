// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { PublicKeyList } from "@/features/profile/public-keys-section"
import { t } from "@/lib/i18n"

/** 用户在个人中心登记的 SSH 公钥；管理员在这里查看和删除（如设备丢失、账号疑似被盗用） */
export function UserPublicKeysSheet({ user, onOpenChange }: { user: { id: string; nickname: string }; onOpenChange: (open: boolean) => void }) {
  return (
    <Sheet open onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{t("{name} 的 SSH 公钥", { name: user.nickname })}</SheetTitle>
          <SheetDescription>{t("修改密码不会使公钥失效，不再需要的公钥请删除。")}</SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto px-4 pb-4">
          <PublicKeyList queryKey={["user-public-keys", user.id]} path={`/users/${encodeURIComponent(user.id)}/public-keys`} emptyText={t("该用户没有登记公钥。")} />
        </div>
      </SheetContent>
    </Sheet>
  )
}
