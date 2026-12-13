import React from "react";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

interface HintLabelProps {
  text: string;
  children: React.ReactNode;
  className?: string;
  side?: "top" | "right" | "bottom" | "left";
  underline?: boolean;
}

export function HintLabel({
  text,
  children,
  className,
  side = "top",
  underline = true,
}: HintLabelProps) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span
          className={cn(
            underline && "border-b border-dashed border-muted-foreground/45 hover:border-foreground/70 cursor-help transition-colors",
            className
          )}
        >
          {children}
        </span>
      </TooltipTrigger>
      <TooltipContent side={side} sideOffset={6} className="max-w-xs leading-relaxed">
        {text}
      </TooltipContent>
    </Tooltip>
  );
}

export function InfoTip({
  text,
  children,
  className,
  side = "top",
}: {
  text: string;
  children?: React.ReactNode;
  className?: string;
  side?: "top" | "right" | "bottom" | "left";
}) {
  if (children) {
    return (
      <HintLabel text={text} side={side} className={className}>
        {children}
      </HintLabel>
    );
  }
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span
          tabIndex={0}
          aria-label={text}
          onClick={(e) => e.stopPropagation()}
          className={cn("inline-flex items-center justify-center px-1 text-[10px] font-medium text-muted-foreground/75 hover:text-foreground cursor-help select-none", className)}
        >
          ?
        </span>
      </TooltipTrigger>
      <TooltipContent side={side} sideOffset={6} className="max-w-xs leading-relaxed">
        {text}
      </TooltipContent>
    </Tooltip>
  );
}
