import type React from "react"
import { cn } from "cn"
import { useTheme, type Theme } from "@/lib/theme"

import { Avatar, AvatarFallback } from "@/components/ui/avatar"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { SidebarMenu, SidebarMenuButton, SidebarMenuItem, useSidebar } from "@/components/ui/sidebar"
import { useAuth } from "@/features/auth/auth-context"
import { SunIcon, MoonIcon, MonitorIcon, PaletteIcon, LogOutIcon, MoreHorizontalIcon, UserIcon, LanguagesIcon, CodeIcon } from "lucide-react"
import { LanguageToggle } from "@/components/language-toggle"
import { Link } from "react-router"
import { t } from "@/lib/i18n"

const THEMES: { value: Theme; label: string; icon: React.ReactNode }[] = [
  { value: "light", label: t("浅色"), icon: <SunIcon className="size-3.5" aria-hidden="true" /> },
  { value: "dark", label: t("深色"), icon: <MoonIcon className="size-3.5" aria-hidden="true" /> },
  { value: "system", label: t("跟随系统"), icon: <MonitorIcon className="size-3.5" aria-hidden="true" /> },
]

function initials(name: string) {
  return name.trim().slice(0, 1).toUpperCase() || "?"
}

// ── Theme Toggle ──

function ThemeSegmentedToggle() {
  const { theme: currentTheme, setTheme } = useTheme()

  return (
    <div role="radiogroup" aria-label={t("主题")} className="bg-muted/60 inline-flex items-center gap-0.5 rounded-full p-0.5">
      {THEMES.map(({ value, label, icon }) => {
        const isActive = currentTheme === value
        return (
          <Button
            key={value}
            type="button"
            role="radio"
            aria-checked={isActive}
            aria-label={label}
            variant="ghost"
            size="icon-xs"
            onClick={() => setTheme(value)}
            className={cn(
              "rounded-full",
              isActive ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"
            )}
          >
            {icon}
          </Button>
        )
      })}
    </div>
  )
}

// ── Nav User ──

export function NavUser() {
  const { isMobile } = useSidebar()
  const { user, logout } = useAuth()
  const displayName = user?.nickname || user?.username || ""

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger
            className="bg-background border-border h-auto shrink-0 border p-1.5 text-sm shadow-sm shadow-black/5 group-data-[collapsible=icon]:justify-center"
            asChild
          >
            <SidebarMenuButton size="lg" aria-label={t("打开用户菜单")}>
              <Avatar className="size-6 transition-all duration-300 ease-in-out in-data-[state=collapsed]:size-7!">
                <AvatarFallback>{initials(displayName)}</AvatarFallback>
              </Avatar>
              <div className="grid min-w-0 flex-1 text-left text-sm leading-tight group-data-[collapsible=icon]:hidden">
                <span className="truncate font-semibold">{displayName}</span>
              </div>
              <MoreHorizontalIcon
                className="mr-1 ml-auto size-4 shrink-0 opacity-50 group-data-[collapsible=icon]:hidden"
                aria-hidden="true"
              />
            </SidebarMenuButton>
          </DropdownMenuTrigger>

          <DropdownMenuContent side={isMobile ? "top" : "right"} align="end" sideOffset={8} className="w-60">
            <DropdownMenuGroup>
              <DropdownMenuLabel className="flex items-center gap-2.5 py-2">
                <Avatar className="size-8 rounded-md">
                  <AvatarFallback>{initials(displayName)}</AvatarFallback>
                </Avatar>
                <div className="flex min-w-0 flex-col">
                  <span className="text-foreground text-sm font-semibold">{displayName}</span>
                  <span className="text-muted-foreground truncate text-xs font-normal">{user?.username}</span>
                </div>
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem asChild>
                <Link to="/profile">
                  <UserIcon aria-hidden="true" />
                  {t("个人中心")}
                </Link>
              </DropdownMenuItem>
              {/* AGPL-3.0 第 13 条：每个用户都要能拿到所运行版本的源码，不要去掉 */}
              {user?.sourceUrl && (
                <DropdownMenuItem asChild>
                  <a href={user.sourceUrl} target="_blank" rel="noopener noreferrer">
                    <CodeIcon aria-hidden="true" />
                    {t("源代码（AGPL-3.0）")}
                    <span className="sr-only">{t("（在新标签页打开）")}</span>
                  </a>
                </DropdownMenuItem>
              )}
              <DropdownMenuSeparator />
              {/* The swatches set a value in place, so the menu outlives the click. */}
              <DropdownMenuItem
                onSelect={(event) => event.preventDefault()}
                className="cursor-default focus:bg-transparent!"
              >
                <PaletteIcon aria-hidden="true" />
                {t("主题")}
                <div className="ml-auto">
                  <ThemeSegmentedToggle />
                </div>
              </DropdownMenuItem>
              <DropdownMenuItem
                onSelect={(event) => event.preventDefault()}
                className="cursor-default focus:bg-transparent!"
              >
                <LanguagesIcon aria-hidden="true" />
                {t("语言")}
                <div className="ml-auto">
                  <LanguageToggle />
                </div>
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem onSelect={() => void logout()}>
                <LogOutIcon aria-hidden="true" />
                {t("退出登录")}
              </DropdownMenuItem>
            </DropdownMenuGroup>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  )
}
