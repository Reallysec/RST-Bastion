import { useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Link, useLocation } from "react-router"
import { Badge } from "@/components/reui/badge"
import { cn } from "cn"

import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  SidebarGroup,
  SidebarGroupContent,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
  useSidebar,
} from "@/components/ui/sidebar"
import { useAuth } from "@/features/auth/auth-context"
import { notificationApi } from "@/features/notifications/notification-api"
import { ee } from "@/ee-registry"
import { NAV_MAIN, WORKER_NAV, type NavChild, type NavItem } from "./data"
import { ChevronRightIcon } from "lucide-react"

const NAV_ITEMS = NAV_MAIN.flatMap((item) => [
  ...(item.id === "setting" ? (ee.navBeforeSetting ?? []) : []),
  item.children ? { ...item, children: [...item.children, ...(ee.nav?.[item.id] ?? [])] } : item,
])
const WORKER_ITEMS = [...WORKER_NAV, ...(ee.workerNav ?? [])]

function isPathActive(pathname: string, to: string) {
  return to === "/" ? pathname === "/" : pathname === to || pathname.startsWith(`${to}/`)
}

function NavSubItem({ child, active }: { child: NavChild; active: boolean }) {
  return (
    <SidebarMenuSubItem>
      <SidebarMenuSubButton asChild isActive={active}>
        <Link to={child.to}>
          <span>{child.label}</span>
        </Link>
      </SidebarMenuSubButton>
    </SidebarMenuSubItem>
  )
}

// Collapsed (icon) rail: the inline submenu would push the next item down, so
// the children open in a side dropdown anchored to the icon button instead.
function CollapsedNavItem({
  item,
  active,
}: {
  item: NavItem & { children: NavChild[] }
  active: boolean
}) {
  return (
    <SidebarMenuItem>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <SidebarMenuButton tooltip={item.label} isActive={active} aria-label={item.label}>
            {item.icon}
            <span>{item.label}</span>
          </SidebarMenuButton>
        </DropdownMenuTrigger>
        <DropdownMenuContent side="right" align="start" sideOffset={8} className="min-w-48">
          <DropdownMenuGroup>
            <DropdownMenuLabel>{item.label}</DropdownMenuLabel>
            {item.children.map((child) => (
              <DropdownMenuItem key={child.id} asChild>
                <Link to={child.to}>{child.label}</Link>
              </DropdownMenuItem>
            ))}
          </DropdownMenuGroup>
        </DropdownMenuContent>
      </DropdownMenu>
    </SidebarMenuItem>
  )
}

function CollapsibleNavItem({ item }: { item: NavItem & { children: NavChild[] } }) {
  const { state } = useSidebar()
  const { pathname } = useLocation()
  const active = item.children.some((c) => isPathActive(pathname, c.to))
  // Kept on the always-mounted parent so the expanded open state survives a
  // collapse/expand cycle instead of resetting when the branch swaps.
  const [open, setOpen] = useState(active)

  if (state === "collapsed") return <CollapsedNavItem item={item} active={active} />

  return (
    <SidebarMenuItem>
      <SidebarMenuButton
        tooltip={item.label}
        isActive={active && !open}
        onClick={() => setOpen((prev) => !prev)}
        aria-expanded={open}
        aria-controls={`subnav-${item.id}`}
      >
        {item.icon}
        <span>{item.label}</span>
        <ChevronRightIcon
          className={cn(
            "ml-auto size-4 shrink-0 opacity-60 transition-transform duration-200",
            open && "rotate-90"
          )}
          aria-hidden="true"
        />
      </SidebarMenuButton>

      {open && (
        <SidebarMenuSub id={`subnav-${item.id}`}>
          {item.children.map((child) => (
            <NavSubItem key={child.id} child={child} active={isPathActive(pathname, child.to)} />
          ))}
        </SidebarMenuSub>
      )}
    </SidebarMenuItem>
  )
}

function LeafNavItem({ item }: { item: NavItem & { to: string } }) {
  const { pathname } = useLocation()
  return (
    <SidebarMenuItem>
      <SidebarMenuButton tooltip={item.label} isActive={isPathActive(pathname, item.to)} asChild>
        <Link to={item.to}>
          {item.icon}
          <span>{item.label}</span>
          {item.badge !== undefined && (
            <SidebarMenuBadge>
              <Badge variant="success-light" size="sm">
                {item.badge}
              </Badge>
            </SidebarMenuBadge>
          )}
        </Link>
      </SidebarMenuButton>
    </SidebarMenuItem>
  )
}

export function NavMain() {
  const { can, user } = useAuth()
  const isWorker = user?.type === "user"
  // 未开通工单审批时隐藏“我的工单”“待我审批”（与顶栏铃铛共用同一个查询；读不到时照常显示）
  const counts = useQuery({ queryKey: ["notifications", "unread"], queryFn: notificationApi.unread, refetchInterval: 20_000, retry: false })
  const ticketsOff = counts.data?.tickets === false

  // 普通用户显示工作台菜单；管理员只显示有权限的菜单
  const items = useMemo(() => {
    const licensed = (feature?: string) => !(feature === "tickets" && ticketsOff)
    return isWorker
      ? WORKER_ITEMS.filter((item) => licensed(item.feature))
      : NAV_ITEMS.map((item) =>
          item.children ? { ...item, children: item.children.filter((c) => (!c.menu || can(c.menu)) && licensed(c.feature)) } : item
        ).filter((item) => (item.children ? item.children.length > 0 : !item.menu || can(item.menu)))
  }, [can, isWorker, ticketsOff])

  return (
    <SidebarGroup>
      <SidebarGroupContent>
        <SidebarMenu className="gap-1!">
          {items.map((item) =>
            item.children ? (
              <CollapsibleNavItem key={item.id} item={item as NavItem & { children: NavChild[] }} />
            ) : (
              <LeafNavItem key={item.id} item={item as NavItem & { to: string }} />
            )
          )}
        </SidebarMenu>
      </SidebarGroupContent>
    </SidebarGroup>
  )
}
