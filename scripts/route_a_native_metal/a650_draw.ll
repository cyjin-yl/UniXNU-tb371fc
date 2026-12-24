; SPDX-License-Identifier: BSD-2-Clause-Patent
; Hand-written AIR for metal_check: a triangle over the lower left half of the target, red, green and blue in its corners.
target datalayout = "e-p:64:64-p1:64:64-p2:64:64-p3:32:32-i64:64-n8:16:32:64"
target triple = "air64-apple-macosx15.0.0"

%varyings = type { <4 x float>, <4 x float> }

define %varyings @a650_vertex(i32 %vid) {
entry:
  %is0 = icmp eq i32 %vid, 0
  %is1 = icmp eq i32 %vid, 1
  %is2 = icmp eq i32 %vid, 2
  %x = select i1 %is1, float 1.0, float -1.0
  %y = select i1 %is2, float 1.0, float -1.0
  %r = select i1 %is0, float 1.0, float 0.0
  %g = select i1 %is1, float 1.0, float 0.0
  %b = select i1 %is2, float 1.0, float 0.0
  %p0 = insertelement <4 x float> <float undef, float undef, float 0.0, float 1.0>, float %x, i32 0
  %p1 = insertelement <4 x float> %p0, float %y, i32 1
  %c0 = insertelement <4 x float> <float undef, float undef, float undef, float 1.0>, float %r, i32 0
  %c1 = insertelement <4 x float> %c0, float %g, i32 1
  %c2 = insertelement <4 x float> %c1, float %b, i32 2
  %v0 = insertvalue %varyings undef, <4 x float> %p1, 0
  %v1 = insertvalue %varyings %v0, <4 x float> %c2, 1
  ret %varyings %v1
}

define <4 x float> @a650_fragment(<4 x float> %position, <4 x float> %color) {
entry:
  ret <4 x float> %color
}

!air.version = !{!0}
!air.vertex = !{!1}
!air.fragment = !{!2}
!0 = !{i32 2, i32 9, i32 0}
!1 = !{%varyings (i32)* @a650_vertex, !3, !4}
!2 = !{<4 x float> (<4 x float>, <4 x float>)* @a650_fragment, !5, !6}
!3 = !{!7, !8}
!4 = !{!9}
!5 = !{!10}
!6 = !{!11, !12}
!7 = !{!"air.position", !"air.arg_type_name", !"float4", !"air.arg_name", !"position"}
!8 = !{!"air.vertex_output", !"generated(5colorDv4_f)", !"air.arg_type_name", !"float4", !"air.arg_name", !"color"}
!9 = !{i32 0, !"air.vertex_id", !"air.arg_type_name", !"uint", !"air.arg_name", !"vid"}
!10 = !{!"air.render_target", i32 0, i32 0, !"air.arg_type_name", !"float4"}
!11 = !{i32 0, !"air.position", !"air.center", !"air.no_perspective", !"air.arg_type_name", !"float4", !"air.arg_name", !"position"}
!12 = !{i32 1, !"air.fragment_input", !"generated(5colorDv4_f)", !"air.center", !"air.perspective", !"air.arg_type_name", !"float4", !"air.arg_name", !"color"}
