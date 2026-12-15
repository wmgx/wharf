import * as React from "react"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "@/lib/utils"
import { Tabs as TabsPrimitive } from "radix-ui"

function Tabs({
  className,
  orientation = "horizontal",
  inlineTools = false,
  value,
  ...props
}: React.ComponentProps<typeof TabsPrimitive.Root> & { inlineTools?: boolean }) {
  const root = React.useRef<HTMLDivElement>(null)
  React.useLayoutEffect(() => {
    if (orientation !== "horizontal") return
    const list = root.current?.querySelector<HTMLElement>('[data-slot="tabs-list"]')
    const active = list?.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]')
    if (!list || !active) return
    const reveal = () => {
      const bounds = list.getBoundingClientRect()
      const item = active.getBoundingClientRect()
      if (item.left < bounds.left) list.scrollLeft += item.left - bounds.left
      else if (item.right > bounds.right) list.scrollLeft += item.right - bounds.right
    }
    reveal()
    const observer = new ResizeObserver(reveal)
    observer.observe(list)
    return () => observer.disconnect()
  }, [orientation, value])
  return (
    <TabsPrimitive.Root
      data-slot="tabs"
      data-orientation={orientation}
      orientation={orientation}
      className={cn(
        "group/tabs flex gap-2 data-[orientation=horizontal]:flex-col",
        inlineTools && "sm:items-end sm:border-b sm:data-[orientation=horizontal]:flex-row sm:[&>[data-slot=tabs-list]]:min-w-0 sm:[&>[data-slot=tabs-list]]:border-b-0 sm:[&>[data-slot=tab-tools]]:shrink-0 sm:[&>[data-slot=tab-tools]]:pb-1",
        className
      )}
      {...props}
      ref={root}
      value={value}
    />
  )
}

/**
 * 全站一级页签统一为下划线样式：整行底边线，选中项蓝色下划线。
 * 二级切换用分段按钮。
 */
const tabsListVariants = cva(
  "[scrollbar-width:none] [&::-webkit-scrollbar]:hidden group/tabs-list flex w-full items-center gap-1 overflow-x-auto border-b text-muted-foreground",
  {
    variants: {
      variant: {
        default: "",
        line: "",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
)

function TabsList({
  className,
  variant = "default",
  ...props
}: React.ComponentProps<typeof TabsPrimitive.List> &
  VariantProps<typeof tabsListVariants>) {
  return (
    <TabsPrimitive.List
      data-slot="tabs-list"
      data-variant={variant}
      className={cn(tabsListVariants({ variant }), className)}
      {...props}
    />
  )
}

function TabsTrigger({
  className,
  ...props
}: React.ComponentProps<typeof TabsPrimitive.Trigger>) {
  return (
    <TabsPrimitive.Trigger
      data-slot="tabs-trigger"
      className={cn(
        "-mb-px inline-flex shrink-0 items-center gap-1.5 border-b-2 border-transparent px-3.5 py-2.5 text-sm font-medium whitespace-nowrap text-muted-foreground transition-colors cursor-pointer hover:text-foreground disabled:pointer-events-none disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring/50 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
        "data-[state=active]:border-primary data-[state=active]:text-foreground",
        className
      )}
      {...props}
    />
  )
}

function TabsContent({
  className,
  ...props
}: React.ComponentProps<typeof TabsPrimitive.Content>) {
  return (
    <TabsPrimitive.Content
      data-slot="tabs-content"
      className={cn("flex-1 min-w-0 outline-none", className)}
      {...props}
    />
  )
}

export { Tabs, TabsList, TabsTrigger, TabsContent, tabsListVariants }
